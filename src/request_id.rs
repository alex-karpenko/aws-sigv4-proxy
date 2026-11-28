use http::{HeaderMap, HeaderValue, Response};
use uuid::Uuid;

/// Header used to correlate a request with its log records.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Returns the client-provided request ID, or generates a new UUID v4 if it is missing or invalid.
pub fn from_headers(headers: &HeaderMap) -> String {
    headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string())
}

/// Echoes the request ID back to the caller so log records can be correlated with responses.
pub fn set_header<B>(response: &mut Response<B>, request_id: &str) {
    if let Ok(value) = HeaderValue::from_str(request_id) {
        response.headers_mut().insert(REQUEST_ID_HEADER, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_client_provided_request_id() {
        let mut headers = HeaderMap::new();
        headers.insert(REQUEST_ID_HEADER, "  client-id-123  ".parse().unwrap());

        assert_eq!(from_headers(&headers), "client-id-123");
    }

    #[test]
    fn generates_request_id_when_header_is_missing_or_blank() {
        assert!(Uuid::parse_str(&from_headers(&HeaderMap::new())).is_ok());

        let mut headers = HeaderMap::new();
        headers.insert(REQUEST_ID_HEADER, "   ".parse().unwrap());
        assert!(Uuid::parse_str(&from_headers(&headers)).is_ok());

        let mut headers = HeaderMap::new();
        headers.insert(REQUEST_ID_HEADER, HeaderValue::from_bytes(&[0xff]).unwrap());
        assert!(Uuid::parse_str(&from_headers(&headers)).is_ok());
    }

    #[test]
    fn echoes_request_id_in_response() {
        let mut response = Response::new(());
        set_header(&mut response, "client-id-123");

        assert_eq!(response.headers()[REQUEST_ID_HEADER], "client-id-123");
    }
}
