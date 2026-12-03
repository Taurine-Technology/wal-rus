//! Azure Blob Storage backend
//!
//! Auth: a shared access signature (AZURE_STORAGE_SAS_TOKEN) appended to every
//! request's query string. A container SAS needs read, add, create, write,
//! delete and list. Shared-key and managed-identity auth are not implemented.
//!
//! Bodies up to BUFFERED_UPLOAD_LIMIT go up in one Put Blob that is retried on
//! transient failures. Larger bodies are staged as BLOCK_SIZE blocks, each
//! retried in place, then committed with Put Block List. The service discards
//! the uncommitted blocks of an abandoned upload after seven days.
//!
//! Errors never carry request URLs: they would expose the SAS signature.
//!
//! Env (parsed by the config layer): WALG_AZ_PREFIX=azure://container/prefix,
//! AZURE_STORAGE_ACCOUNT, AZURE_STORAGE_SAS_TOKEN, AZURE_ENDPOINT_SUFFIX
//! (default core.windows.net), WALG_AZ_ENDPOINT (account URL for emulators and
//! private endpoints, e.g. http://127.0.0.1:10000/devstoreaccount1)

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{Bytes, BytesMut};
use futures::{StreamExt, TryStreamExt, stream};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use quick_xml::Reader;
use quick_xml::events::Event;
use reqwest::header::CONTENT_LENGTH;
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode};
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::io::StreamReader;

use super::{
    AsyncReader, ObjectMeta, ObjectStream, PutIfAbsentOutcome, Result, Storage, StorageError,
    UploadBody, is_transient_status,
};
use crate::retry::{RetryPolicy, with_retry};
use crate::time::{Timestamp, days_from_civil};

/// REST API version sent as `x-ms-version`
const API_VERSION: &str = "2021-12-02";
const DEFAULT_ENDPOINT_SUFFIX: &str = "core.windows.net";
/// Match S3's single PUT limit
const BUFFERED_UPLOAD_LIMIT: u64 = 32 * 1024 * 1024;
const BLOCK_SIZE: usize = 8 * 1024 * 1024;
/// Blocks in flight across every concurrent staged upload, as S3's parts
const MAX_INFLIGHT_BLOCKS: usize = 8;
/// Service limit per blob: 390 GiB at BLOCK_SIZE
const MAX_BLOCKS: usize = 50_000;
/// Error bodies are XML; keep enough to show the code and message
const ERROR_BODY_LIMIT: usize = 1024;

/// Blob names keep '/' literal; every other reserved byte is escaped
const PATH_ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'/');

const QUERY_ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

#[derive(Clone)]
pub struct AzureConfig {
    pub account: String,
    pub container: String,
    pub prefix: String,
    /// SAS query string; a leading '?' is ignored
    pub sas_token: String,
    /// Account URL override (emulator, private endpoint)
    pub endpoint: Option<String>,
    /// DNS suffix of the public account URL
    pub endpoint_suffix: Option<String>,
}

/// The SAS is a bearer credential: never print it
impl std::fmt::Debug for AzureConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AzureConfig")
            .field("account", &self.account)
            .field("container", &self.container)
            .field("prefix", &self.prefix)
            .field("sas_token", &"<redacted>")
            .field("endpoint", &self.endpoint)
            .field("endpoint_suffix", &self.endpoint_suffix)
            .finish()
    }
}

#[derive(Clone)]
pub struct AzureStorage {
    cfg: AzureConfig,
    client: Client,
    /// `<account URL>/<container>`, no trailing slash
    container_url: String,
    sas: String,
    retry_policy: RetryPolicy,
    block_permits: Arc<Semaphore>,
}

impl AzureStorage {
    pub fn new(cfg: AzureConfig) -> Result<Self> {
        Self::with_retry_policy(cfg, RetryPolicy::default())
    }

    pub fn with_retry_policy(cfg: AzureConfig, retry_policy: RetryPolicy) -> Result<Self> {
        if cfg.container.is_empty() {
            return Err(StorageError::Config("azure container is empty".into()));
        }
        let sas = cfg.sas_token.trim().trim_start_matches('?').to_string();
        if sas.is_empty() {
            return Err(StorageError::Config(
                "AZURE_STORAGE_SAS_TOKEN is required".into(),
            ));
        }
        let account_url = match cfg
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(ep) => ep.trim_end_matches('/').to_string(),
            None => {
                if cfg.account.is_empty() {
                    return Err(StorageError::Config(
                        "AZURE_STORAGE_ACCOUNT is required".into(),
                    ));
                }
                let suffix = cfg
                    .endpoint_suffix
                    .as_deref()
                    .map(|s| s.trim().trim_matches('.'))
                    .filter(|s| !s.is_empty())
                    .unwrap_or(DEFAULT_ENDPOINT_SUFFIX);
                format!("https://{}.blob.{suffix}", cfg.account)
            }
        };
        let client = Client::builder()
            .connect_timeout(crate::storage::CONNECT_TIMEOUT)
            .read_timeout(crate::storage::READ_TIMEOUT)
            .build()
            .map_err(|e| StorageError::Config(e.without_url().to_string()))?;
        Ok(Self {
            container_url: format!("{account_url}/{}", cfg.container),
            sas,
            cfg,
            client,
            retry_policy,
            block_permits: Arc::new(Semaphore::new(MAX_INFLIGHT_BLOCKS)),
        })
    }

    fn full_key(&self, key: &str) -> String {
        super::join_prefix_key(&self.cfg.prefix, key)
    }

    fn blob_url(&self, key: &str, query: &[(&str, &str)]) -> String {
        let full = self.full_key(key);
        let blob = utf8_percent_encode(&full, PATH_ENCODE);
        self.with_query(format!("{}/{blob}", self.container_url), query)
    }

    fn with_query(&self, mut url: String, query: &[(&str, &str)]) -> String {
        url.push('?');
        for (k, v) in query {
            url.push_str(k);
            url.push('=');
            url.extend(utf8_percent_encode(v, QUERY_ENCODE));
            url.push('&');
        }
        url.push_str(&self.sas);
        url
    }

    fn request(&self, method: Method, url: &str) -> RequestBuilder {
        self.client
            .request(method, url)
            .header("x-ms-version", API_VERSION)
    }

    /// PUT with an explicit Content-Length. The client omits it for an empty
    /// body, and the service rejects a PUT without one
    fn upload(&self, url: &str, body: Bytes) -> RequestBuilder {
        self.request(Method::PUT, url)
            .header(CONTENT_LENGTH, body.len())
            .body(body)
    }

    async fn send(&self, req: RequestBuilder) -> Result<Response> {
        req.send().await.map_err(redact)
    }

    /// One Put Blob of a buffered body, retried in place on transient failures.
    /// Other responses are returned for the caller to interpret
    async fn put_blob(&self, key: &str, body: Bytes, if_absent: bool) -> Result<Response> {
        let url = self.blob_url(key, &[]);
        with_retry(&self.retry_policy, StorageError::is_transient, || {
            let body = body.clone();
            let url = &url;
            async move {
                let mut req = self
                    .upload(url, body)
                    .header("x-ms-blob-type", "BlockBlob")
                    .header("content-type", "application/octet-stream");
                if if_absent {
                    req = req.header("if-none-match", "*");
                }
                let resp = self.send(req).await?;
                if is_transient_status(resp.status().as_u16()) {
                    return Err(http_error(resp, "azure put").await);
                }
                Ok(resp)
            }
        })
        .await
    }

    async fn put_block(&self, key: &str, block_id: &str, chunk: Bytes) -> Result<()> {
        let url = self.blob_url(key, &[("comp", "block"), ("blockid", block_id)]);
        with_retry(&self.retry_policy, StorageError::is_transient, || {
            let chunk = chunk.clone();
            let url = &url;
            async move {
                let resp = self.send(self.upload(url, chunk)).await?;
                check_status(resp, "azure put block").await.map(drop)
            }
        })
        .await
    }

    async fn put_block_list(&self, key: &str, ids: &[String]) -> Result<()> {
        let mut xml = String::from(r#"<?xml version="1.0" encoding="utf-8"?><BlockList>"#);
        for id in ids {
            xml.push_str("<Latest>");
            xml.push_str(id);
            xml.push_str("</Latest>");
        }
        xml.push_str("</BlockList>");
        let body = Bytes::from(xml);
        let url = self.blob_url(key, &[("comp", "blocklist")]);
        with_retry(&self.retry_policy, StorageError::is_transient, || {
            let body = body.clone();
            let url = &url;
            async move {
                let req = self
                    .upload(url, body)
                    .header("content-type", "application/xml")
                    .header("x-ms-blob-content-type", "application/octet-stream");
                check_status(self.send(req).await?, "azure put block list")
                    .await
                    .map(drop)
            }
        })
        .await
    }

    /// Stage blocks while reading the next one, then commit them in order.
    /// Reads stay sequential so block boundaries are deterministic
    async fn put_staged(&self, key: &str, mut body: AsyncReader) -> Result<()> {
        let nonce = upload_nonce();
        let this = Arc::new(self.clone());
        let key = Arc::new(key.to_string());
        let mut join: JoinSet<Result<()>> = JoinSet::new();
        let mut ids: Vec<String> = Vec::new();
        let mut first_err: Option<StorageError> = None;

        'read: loop {
            // Stop reading the source as soon as any staged block has failed
            while let Some(done) = join.try_join_next() {
                match done {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => first_err = Some(e),
                    Err(je) => {
                        first_err = Some(StorageError::Transport(format!("azure block task: {je}")))
                    }
                }
                if first_err.is_some() {
                    break 'read;
                }
            }
            let mut buf = BytesMut::with_capacity(BLOCK_SIZE);
            while buf.len() < BLOCK_SIZE {
                match body.read_buf(&mut buf).await {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) => {
                        first_err = Some(e.into());
                        break 'read;
                    }
                }
            }
            let filled = buf.len();
            if filled == 0 {
                break;
            }
            if ids.len() == MAX_BLOCKS {
                first_err = Some(StorageError::Config(format!(
                    "azure blob exceeds {MAX_BLOCKS} blocks of {BLOCK_SIZE} B"
                )));
                break;
            }
            let id = block_id(nonce, ids.len());
            ids.push(id.clone());
            // Acquire before spawning so reading backpressures once the budget
            // is exhausted, capping resident block buffers
            let permit = match self.block_permits.clone().acquire_owned().await {
                Ok(p) => p,
                Err(_) => {
                    first_err = Some(StorageError::Config("block permit pool closed".into()));
                    break;
                }
            };
            let (this, key, chunk) = (this.clone(), key.clone(), buf.freeze());
            join.spawn(async move {
                let _permit = permit;
                this.put_block(&key, &id, chunk).await
            });
            if filled < BLOCK_SIZE {
                break;
            }
        }

        if first_err.is_none() {
            while let Some(joined) = join.join_next().await {
                let err = match joined {
                    Ok(Ok(())) => continue,
                    Ok(Err(e)) => e,
                    Err(je) => StorageError::Transport(format!("azure block task: {je}")),
                };
                first_err = Some(err);
                break;
            }
        }
        if let Some(e) = first_err {
            join.shutdown().await;
            return Err(e);
        }
        self.put_block_list(&key, &ids).await
    }

    async fn list_page(
        &self,
        prefix: &str,
        marker: &str,
    ) -> Result<(Vec<ObjectMeta>, Option<String>)> {
        let mut query = vec![
            ("restype", "container"),
            ("comp", "list"),
            ("prefix", prefix),
        ];
        if !marker.is_empty() {
            query.push(("marker", marker));
        }
        let url = self.with_query(self.container_url.clone(), &query);
        let xml = with_retry(&self.retry_policy, StorageError::is_transient, || async {
            let resp = self.send(self.request(Method::GET, &url)).await?;
            check_status(resp, "azure list")
                .await?
                .text()
                .await
                .map_err(redact)
        })
        .await?;
        parse_list(&xml, &self.cfg.prefix)
    }
}

fn redact(e: reqwest::Error) -> StorageError {
    StorageError::from(e.without_url())
}

/// Distinguishes the blocks of concurrent uploads to the same blob name
fn upload_nonce() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    nanos ^ (u64::from(std::process::id()) << 32)
}

/// Base64 of a fixed-width string: the service requires one ID length per blob
fn block_id(nonce: u64, index: usize) -> String {
    STANDARD.encode(format!("{nonce:016x}{index:06}"))
}

async fn http_error(resp: Response, what: &str) -> StorageError {
    let status = resp.status().as_u16();
    let code = resp
        .headers()
        .get("x-ms-error-code")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut body = resp.text().await.unwrap_or_default();
    if body.len() > ERROR_BODY_LIMIT {
        let mut end = ERROR_BODY_LIMIT;
        while !body.is_char_boundary(end) {
            end -= 1;
        }
        body.truncate(end);
    }
    StorageError::Http {
        status,
        body: format!("{what}: {code} {body}").trim_end().to_string(),
    }
}

async fn check_status(resp: Response, what: &str) -> Result<Response> {
    if resp.status().is_success() {
        Ok(resp)
    } else {
        Err(http_error(resp, what).await)
    }
}

/// `x-ms-error-code` values meaning the blob was already there
fn is_already_exists(resp: &Response) -> bool {
    match resp.status() {
        StatusCode::PRECONDITION_FAILED => true,
        StatusCode::CONFLICT => matches!(
            resp.headers()
                .get("x-ms-error-code")
                .and_then(|v| v.to_str().ok()),
            Some("BlobAlreadyExists" | "ConditionNotMet")
        ),
        _ => false,
    }
}

/// RFC 1123 dates as List Blobs reports them: `Wed, 03 Dec 2026 10:11:12 GMT`
fn parse_rfc1123(s: &str) -> Option<Timestamp> {
    let (_, rest) = s.trim().split_once(", ")?;
    let mut parts = rest.split_ascii_whitespace();
    let day: u32 = parts.next()?.parse().ok()?;
    let month = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    let mut hms = parts.next()?.split(':').map(|v| v.parse::<i64>().ok());
    let (h, m, sec) = (hms.next()??, hms.next()??, hms.next()??);
    if parts.next()? != "GMT" || parts.next().is_some() || hms.next().is_some() {
        return None;
    }
    if !(1..=31).contains(&day)
        || !(0..24).contains(&h)
        || !(0..60).contains(&m)
        || !(0..61).contains(&sec)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(Timestamp::from_unix(
        days * 86_400 + h * 3_600 + m * 60 + sec,
        0,
    ))
}

fn decode_text(t: &quick_xml::events::BytesText) -> Result<String> {
    let unescaped = quick_xml::escape::unescape(t)
        .map_err(|e| StorageError::InvalidResponse(format!("xml unescape: {e}")))?;
    Ok(unescaped.into_owned())
}

#[derive(Clone, Copy, PartialEq)]
enum ListField {
    None,
    Name,
    Size,
    LastModified,
    NextMarker,
}

/// Parse a List Blobs page into metadata keyed relative to `strip_prefix`
fn parse_list(xml: &str, strip_prefix: &str) -> Result<(Vec<ObjectMeta>, Option<String>)> {
    let xml_err =
        |e: &dyn std::fmt::Display| StorageError::InvalidResponse(format!("list xml: {e}"));
    let mut reader = Reader::from_str(xml);
    let mut out = Vec::new();
    let mut marker = String::new();
    let mut in_blob = false;
    let mut field = ListField::None;
    let mut name = String::new();
    let mut size = 0u64;
    let mut last_modified = None;
    loop {
        // Entity references arrive as separate events between text runs, so
        // the free-text fields accumulate across both
        let text = match reader.read_event().map_err(|e| xml_err(&e))? {
            Event::Eof => break,
            Event::Start(e) => {
                match e.local_name().as_ref() {
                    "Blob" => {
                        in_blob = true;
                        name.clear();
                        size = 0;
                        last_modified = None;
                    }
                    "Name" if in_blob => field = ListField::Name,
                    "Content-Length" if in_blob => field = ListField::Size,
                    "Last-Modified" if in_blob => field = ListField::LastModified,
                    "NextMarker" if !in_blob => field = ListField::NextMarker,
                    _ => {}
                }
                continue;
            }
            Event::Text(t) if field != ListField::None => decode_text(&t)?,
            Event::GeneralRef(r) if field != ListField::None => {
                match r.resolve_char_ref().map_err(|e| xml_err(&e))? {
                    Some(ch) => ch.to_string(),
                    None => {
                        let entity = r.xml10_content();
                        quick_xml::escape::resolve_predefined_entity(&entity)
                            .ok_or_else(|| xml_err(&format!("unknown entity &{entity};")))?
                            .to_string()
                    }
                }
            }
            Event::End(e) => {
                if e.local_name().as_ref() == "Blob" {
                    in_blob = false;
                    let key = match name.strip_prefix(strip_prefix.trim_end_matches('/')) {
                        Some(rest) if !strip_prefix.is_empty() => {
                            rest.trim_start_matches('/').to_string()
                        }
                        _ => std::mem::take(&mut name),
                    };
                    out.push(ObjectMeta {
                        key,
                        size,
                        last_modified,
                    });
                }
                field = ListField::None;
                continue;
            }
            _ => continue,
        };
        match field {
            ListField::Name => name.push_str(&text),
            ListField::NextMarker => marker.push_str(&text),
            ListField::Size => size = text.trim().parse().unwrap_or(0),
            ListField::LastModified => last_modified = parse_rfc1123(&text),
            ListField::None => {}
        }
    }
    let marker = marker.trim();
    Ok((out, (!marker.is_empty()).then(|| marker.to_string())))
}

#[async_trait]
impl Storage for AzureStorage {
    fn describe(&self) -> String {
        format!("azure://{}/{}", self.cfg.container, self.cfg.prefix)
    }

    async fn put(&self, key: &str, body: AsyncReader, size_hint: Option<u64>) -> Result<()> {
        match UploadBody::read(body, size_hint, BUFFERED_UPLOAD_LIMIT).await? {
            UploadBody::Buffered(bytes) => {
                let resp = self.put_blob(key, bytes, false).await?;
                check_status(resp, "azure put").await.map(drop)
            }
            UploadBody::Stream(body) => self.put_staged(key, body).await,
        }
    }

    async fn put_if_absent(
        &self,
        key: &str,
        body: AsyncReader,
        size_hint: Option<u64>,
    ) -> Result<PutIfAbsentOutcome> {
        // A staged upload commits without a precondition, so only a single Put
        // Blob is atomic. Larger bodies are rejected rather than split
        let UploadBody::Buffered(bytes) =
            UploadBody::read(body, size_hint, BUFFERED_UPLOAD_LIMIT).await?
        else {
            return Err(StorageError::Config(format!(
                "put_if_absent body exceeds single-request limit {BUFFERED_UPLOAD_LIMIT} B"
            )));
        };
        // A retry after a lost response reports AlreadyExists for our own write
        let resp = self.put_blob(key, bytes, true).await?;
        if resp.status().is_success() {
            Ok(PutIfAbsentOutcome::Created)
        } else if is_already_exists(&resp) {
            Ok(PutIfAbsentOutcome::AlreadyExists)
        } else {
            Err(http_error(resp, "azure put_if_absent").await)
        }
    }

    async fn get(&self, key: &str) -> Result<AsyncReader> {
        let url = self.blob_url(key, &[]);
        let resp = with_retry(&self.retry_policy, StorageError::is_transient, || async {
            let resp = self.send(self.request(Method::GET, &url)).await?;
            if resp.status() == StatusCode::NOT_FOUND {
                return Err(StorageError::NotFound(key.to_string()));
            }
            check_status(resp, "azure get").await
        })
        .await?;
        let stream = resp
            .bytes_stream()
            .map_err(|e| std::io::Error::other(e.without_url().to_string()));
        Ok(Box::pin(StreamReader::new(stream)))
    }

    async fn exists(&self, key: &str) -> Result<bool> {
        let url = self.blob_url(key, &[]);
        with_retry(&self.retry_policy, StorageError::is_transient, || async {
            let resp = self.send(self.request(Method::HEAD, &url)).await?;
            if resp.status() == StatusCode::NOT_FOUND {
                return Ok(false);
            }
            check_status(resp, "azure exists").await.map(|_| true)
        })
        .await
    }

    async fn list(&self, prefix: &str) -> Result<ObjectStream> {
        let s = stream::unfold(
            (Some(String::new()), self.clone(), self.full_key(prefix)),
            |(marker, az, prefix)| async move {
                match az.list_page(&prefix, &marker?).await {
                    Ok((items, next)) => Some((Ok(items), (next, az, prefix))),
                    Err(e) => Some((Err(e), (None, az, prefix))),
                }
            },
        )
        .flat_map(|res| match res {
            Ok(v) => stream::iter(v.into_iter().map(Ok)).left_stream(),
            Err(e) => stream::iter(std::iter::once(Err(e))).right_stream(),
        });
        Ok(Box::pin(s))
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let url = self.blob_url(key, &[]);
        with_retry(&self.retry_policy, StorageError::is_transient, || async {
            let req = self
                .request(Method::DELETE, &url)
                .header("x-ms-delete-snapshots", "include");
            let resp = self.send(req).await?;
            if resp.status() == StatusCode::NOT_FOUND {
                return Ok(());
            }
            check_status(resp, "azure delete").await.map(drop)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::test_http::{Req, Resp, drain_keys, payload, read_all, reader, serve};
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    const SAS: &str = "sv=2021-12-02&sr=c&sp=racwdl&sig=SECRET%2Bsig";

    fn cfg(endpoint: Option<String>) -> AzureConfig {
        AzureConfig {
            account: "acct".into(),
            container: "walrus".into(),
            prefix: "p".into(),
            sas_token: format!("?{SAS}"),
            endpoint,
            endpoint_suffix: None,
        }
    }

    fn quick_retries() -> RetryPolicy {
        RetryPolicy {
            max_attempts: 3,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(1),
            jitter: false,
        }
    }

    fn emulator(base: String) -> AzureStorage {
        AzureStorage::with_retry_policy(cfg(Some(format!("{base}/acct"))), quick_retries()).unwrap()
    }

    #[test]
    fn urls_use_account_host_and_carry_the_sas() {
        let s = AzureStorage::new(cfg(None)).unwrap();
        assert_eq!(
            s.blob_url("wal_005/a b+c.zst", &[]),
            format!("https://acct.blob.core.windows.net/walrus/p/wal_005/a%20b%2Bc.zst?{SAS}")
        );
        assert_eq!(
            s.blob_url("x", &[("comp", "block"), ("blockid", "MDA=")]),
            format!(
                "https://acct.blob.core.windows.net/walrus/p/x?comp=block&blockid=MDA%3D&{SAS}"
            )
        );
        let suffixed = AzureStorage::new(AzureConfig {
            endpoint_suffix: Some("core.chinacloudapi.cn".into()),
            ..cfg(None)
        })
        .unwrap();
        assert!(
            suffixed
                .container_url
                .starts_with("https://acct.blob.core.chinacloudapi.cn/")
        );
        assert_eq!(s.describe(), "azure://walrus/p");
    }

    #[test]
    fn config_requires_sas_and_hides_it() {
        for sas in ["", "?", "  "] {
            let err = AzureStorage::new(AzureConfig {
                sas_token: sas.into(),
                ..cfg(None)
            })
            .err()
            .unwrap();
            assert!(err.to_string().contains("AZURE_STORAGE_SAS_TOKEN"), "{err}");
        }
        assert!(
            AzureStorage::new(AzureConfig {
                account: String::new(),
                ..cfg(None)
            })
            .is_err()
        );
        assert!(!format!("{:?}", cfg(None)).contains("SECRET"));
    }

    #[test]
    fn rfc1123_dates_parse_to_utc() {
        let t = parse_rfc1123("Wed, 03 Dec 2026 10:11:12 GMT").unwrap();
        assert_eq!(t.rfc3339_secs(), "2026-12-03T10:11:12Z");
        let leap = parse_rfc1123("Thu, 29 Feb 2024 23:59:59 GMT").unwrap();
        assert_eq!(leap.rfc3339_secs(), "2024-02-29T23:59:59Z");
        for bad in [
            "2026-12-03T10:11:12Z",
            "Wed, 03 Foo 2026 10:11:12 GMT",
            "Wed, 03 Dec 2026 10:11 GMT",
            "Wed, 03 Dec 2026 25:11:12 GMT",
            "Wed, 03 Dec 2026 10:11:12 PST",
        ] {
            assert!(parse_rfc1123(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn list_xml_strips_prefix_and_reads_marker() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ServiceEndpoint="http://x/" ContainerName="walrus">
  <Prefix>p/</Prefix>
  <Blobs>
    <Blob><Name>p/basebackups_005/base_1_backup_stop_sentinel.json</Name>
      <Properties><Last-Modified>Wed, 03 Dec 2026 10:11:12 GMT</Last-Modified>
        <Content-Length>42</Content-Length></Properties></Blob>
    <Blob><Name>p/wal_005/a&amp;b</Name>
      <Properties><Content-Length>7</Content-Length></Properties></Blob>
  </Blobs>
  <NextMarker>2!88!marker</NextMarker>
</EnumerationResults>"#;
        let (items, next) = parse_list(xml, "p").unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(
            items[0].key,
            "basebackups_005/base_1_backup_stop_sentinel.json"
        );
        assert_eq!(items[0].size, 42);
        assert_eq!(
            items[0].last_modified.unwrap().rfc3339_secs(),
            "2026-12-03T10:11:12Z"
        );
        assert_eq!(items[1].key, "wal_005/a&b");
        assert!(items[1].last_modified.is_none());
        assert_eq!(next.as_deref(), Some("2!88!marker"));

        let last = "<EnumerationResults><Blobs/><NextMarker/></EnumerationResults>";
        assert_eq!(parse_list(last, "p").unwrap().1, None);
    }

    #[test]
    fn block_ids_share_one_length() {
        let ids: Vec<String> = [0, 9, 49_999]
            .iter()
            .map(|i| block_id(u64::MAX, *i))
            .collect();
        assert!(ids.iter().all(|id| id.len() == ids[0].len()));
        assert_ne!(block_id(1, 0), block_id(2, 0));
    }

    /// In-memory Blob service: committed blobs, staged blocks, If-None-Match
    #[derive(Default)]
    struct Blobs {
        committed: BTreeMap<String, Vec<u8>>,
        staged: BTreeMap<(String, String), Vec<u8>>,
        requests: Vec<String>,
    }

    fn blob_service(state: Arc<Mutex<Blobs>>) -> impl Fn(&Req) -> Resp + Send + Sync + 'static {
        move |req: &Req| {
            let mut st = state.lock().unwrap();
            let sas_ok =
                req.query("sig") == Some("SECRET+sig") && req.query("sp") == Some("racwdl");
            if !sas_ok || req.headers.get("x-ms-version").map(String::as_str) != Some(API_VERSION) {
                return Resp::new(403).header("x-ms-error-code", "AuthenticationFailed");
            }
            // Like the service, refuse a PUT whose Content-Length is missing
            if req.method == "PUT"
                && req.headers.get("content-length").map(String::as_str)
                    != Some(req.body.len().to_string().as_str())
            {
                return Resp::new(411).header("x-ms-error-code", "MissingContentLengthHeader");
            }
            st.requests.push(format!(
                "{} {}",
                req.method,
                req.query("comp").unwrap_or("")
            ));
            let Some(path) = req.path.strip_prefix("/acct/walrus") else {
                return Resp::new(404).header("x-ms-error-code", "ContainerNotFound");
            };
            if path.is_empty() && req.query("comp") == Some("list") {
                let prefix = req.query("prefix").unwrap_or("").to_string();
                let start: usize = req
                    .query("marker")
                    .and_then(|m| m.parse().ok())
                    .unwrap_or(0);
                let names: Vec<_> = st
                    .committed
                    .iter()
                    .filter(|(k, _)| k.starts_with(&prefix))
                    .map(|(k, v)| (k.clone(), v.len()))
                    .collect();
                let end = (start + 2).min(names.len());
                let mut xml = String::from("<EnumerationResults><Blobs>");
                for (k, len) in &names[start..end] {
                    xml.push_str(&format!(
                        "<Blob><Name>{k}</Name><Properties><Last-Modified>Wed, 03 Dec 2026 10:11:12 GMT</Last-Modified><Content-Length>{len}</Content-Length></Properties></Blob>"
                    ));
                }
                xml.push_str("</Blobs><NextMarker>");
                if end < names.len() {
                    xml.push_str(&end.to_string());
                }
                xml.push_str("</NextMarker></EnumerationResults>");
                return Resp::new(200).body(xml.into_bytes());
            }
            let name = crate::storage::test_http::pct_decode(path.trim_start_matches('/'));
            match (req.method.as_str(), req.query("comp")) {
                ("PUT", Some("block")) => {
                    let id = req.query("blockid").unwrap_or("").to_string();
                    st.staged.insert((name, id), req.body.clone());
                    Resp::new(201)
                }
                ("PUT", Some("blocklist")) => {
                    let body = String::from_utf8(req.body.clone()).unwrap();
                    let mut data = Vec::new();
                    for part in body.split("<Latest>").skip(1) {
                        let id = part.split("</Latest>").next().unwrap().to_string();
                        match st.staged.remove(&(name.clone(), id)) {
                            Some(b) => data.extend(b),
                            None => {
                                return Resp::new(400)
                                    .header("x-ms-error-code", "InvalidBlockList");
                            }
                        }
                    }
                    st.committed.insert(name, data);
                    Resp::new(201)
                }
                ("PUT", None) => {
                    if req.headers.get("x-ms-blob-type").map(String::as_str) != Some("BlockBlob") {
                        return Resp::new(400).header("x-ms-error-code", "MissingRequiredHeader");
                    }
                    if req.headers.get("if-none-match").map(String::as_str) == Some("*")
                        && st.committed.contains_key(&name)
                    {
                        return Resp::new(409).header("x-ms-error-code", "BlobAlreadyExists");
                    }
                    st.committed.insert(name, req.body.clone());
                    Resp::new(201)
                }
                ("GET" | "HEAD", None) => match st.committed.get(&name) {
                    Some(b) if req.method == "GET" => Resp::new(200).body(b.clone()),
                    Some(_) => Resp::new(200),
                    None => Resp::new(404).header("x-ms-error-code", "BlobNotFound"),
                },
                ("DELETE", None) => match st.committed.remove(&name) {
                    Some(_) => Resp::new(202),
                    None => Resp::new(404).header("x-ms-error-code", "BlobNotFound"),
                },
                _ => Resp::new(400),
            }
        }
    }

    #[tokio::test]
    async fn roundtrip_against_mock_service() {
        let state = Arc::new(Mutex::new(Blobs::default()));
        let s = emulator(serve(blob_service(state.clone())).await);

        s.put("wal_005/a.zst", reader(b"hello"), None)
            .await
            .unwrap();
        assert_eq!(
            read_all(s.get("wal_005/a.zst").await.unwrap()).await,
            b"hello"
        );
        assert!(s.exists("wal_005/a.zst").await.unwrap());
        assert!(!s.exists("nope").await.unwrap());
        assert!(matches!(
            s.get("nope").await,
            Err(StorageError::NotFound(_))
        ));

        s.put("empty", reader(b""), Some(0)).await.unwrap();
        assert_eq!(read_all(s.get("empty").await.unwrap()).await, b"");

        for k in ["b", "c", "d"] {
            s.put(k, reader(k.as_bytes()), None).await.unwrap();
        }
        let mut keys = drain_keys(&s, "").await;
        keys.sort();
        assert_eq!(keys, ["b", "c", "d", "empty", "wal_005/a.zst"]);
        assert_eq!(drain_keys(&s, "wal_005/").await, ["wal_005/a.zst"]);

        assert_eq!(
            s.put_if_absent("cond", reader(b"one"), None).await.unwrap(),
            PutIfAbsentOutcome::Created
        );
        assert_eq!(
            s.put_if_absent("cond", reader(b"two"), None).await.unwrap(),
            PutIfAbsentOutcome::AlreadyExists
        );
        assert_eq!(read_all(s.get("cond").await.unwrap()).await, b"one");

        s.delete("b").await.unwrap();
        assert!(!s.exists("b").await.unwrap());
        s.delete("ghost").await.unwrap();
    }

    #[tokio::test]
    async fn large_bodies_are_staged_in_order() {
        let state = Arc::new(Mutex::new(Blobs::default()));
        let s = emulator(serve(blob_service(state.clone())).await);
        let data = payload(BUFFERED_UPLOAD_LIMIT as usize + 3 * BLOCK_SIZE / 2);
        s.put("big", reader(&data), None).await.unwrap();
        assert_eq!(read_all(s.get("big").await.unwrap()).await, data);

        let st = state.lock().unwrap();
        assert!(st.staged.is_empty(), "every staged block was committed");
        let blocks = st.requests.iter().filter(|r| *r == "PUT block").count();
        assert_eq!(blocks, data.len().div_ceil(BLOCK_SIZE));
        assert_eq!(
            st.requests.iter().filter(|r| *r == "PUT blocklist").count(),
            1
        );
    }

    #[tokio::test]
    async fn transient_failures_retry_and_auth_failures_do_not() {
        // Every distinct write fails once with 503 before reaching the service
        let seen = Arc::new(Mutex::new(std::collections::HashSet::new()));
        let busy = Arc::new(AtomicU32::new(0));
        let (sn, b) = (seen.clone(), busy.clone());
        let state = Arc::new(Mutex::new(Blobs::default()));
        let inner = blob_service(state);
        let base = serve(move |req: &Req| {
            if req.path.ends_with("/denied") {
                return Resp::new(403)
                    .header("x-ms-error-code", "AuthenticationFailed")
                    .body(b"<Error><Code>AuthenticationFailed</Code></Error>".to_vec());
            }
            let write = format!(
                "{} {} {}",
                req.path,
                req.query("comp").unwrap_or(""),
                req.query("blockid").unwrap_or("")
            );
            if req.method == "PUT" && sn.lock().unwrap().insert(write) {
                b.fetch_add(1, Ordering::SeqCst);
                return Resp::new(503).header("x-ms-error-code", "ServerBusy");
            }
            inner(req)
        })
        .await;
        let s = emulator(base.clone());
        s.put("a", reader(b"hello"), None).await.unwrap();
        let data = payload(BUFFERED_UPLOAD_LIMIT as usize + 1);
        s.put("big", reader(&data), None).await.unwrap();
        assert_eq!(read_all(s.get("big").await.unwrap()).await, data);
        // one Put Blob, five blocks, one block list
        assert_eq!(busy.load(Ordering::SeqCst), 7);

        let err = s.get("denied").await.err().unwrap().to_string();
        assert!(
            err.contains("403") && err.contains("AuthenticationFailed"),
            "{err}"
        );
        assert!(!err.contains("SECRET"), "error leaks the SAS: {err}");
    }

    #[tokio::test]
    async fn a_failed_block_stops_reading_the_source() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        // Endless source that counts bytes handed out
        struct Endless(Arc<std::sync::atomic::AtomicU64>);
        impl tokio::io::AsyncRead for Endless {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                let n = buf.remaining();
                buf.put_slice(&vec![7u8; n]);
                self.0.fetch_add(n as u64, Ordering::SeqCst);
                Poll::Ready(Ok(()))
            }
        }
        let base = serve(|_req: &Req| {
            Resp::new(403).header("x-ms-error-code", "AuthorizationPermissionMismatch")
        })
        .await;
        let s = emulator(base);
        let read = Arc::new(std::sync::atomic::AtomicU64::new(0));
        // Without the fail-fast check the endless source is read forever
        let put = s.put("big", Box::pin(Endless(read.clone())), Some(u64::MAX));
        let err = tokio::time::timeout(Duration::from_secs(20), put)
            .await
            .expect("upload kept reading after a failed block")
            .err()
            .unwrap();
        assert!(err.to_string().contains("403"), "{err}");
        let limit = ((MAX_INFLIGHT_BLOCKS + 2) * BLOCK_SIZE) as u64;
        assert!(
            read.load(Ordering::SeqCst) <= limit,
            "kept reading after a failed block"
        );
    }

    #[tokio::test]
    async fn transport_errors_do_not_leak_the_sas() {
        // Nothing listens on port 1: the connect error names the URL unless redacted
        let s = AzureStorage::with_retry_policy(
            cfg(Some("http://127.0.0.1:1/acct".into())),
            quick_retries(),
        )
        .unwrap();
        let err = s.exists("x").await.err().unwrap().to_string();
        assert!(!err.contains("SECRET") && !err.contains("sig="), "{err}");
    }
}
