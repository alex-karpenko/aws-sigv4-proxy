use http::{HeaderMap, HeaderName, HeaderValue, Response};
use uuid::Uuid;

/// Header used to correlate a request with its log records.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Parses the header name from the command line.
pub fn parse_header_name(value: &str) -> Result<HeaderName, String> {
    HeaderName::from_bytes(value.as_bytes()).map_err(|err| err.to_string())
}

/// Returns the client-provided request ID, or generates a new UUID v4 if it is missing or invalid.
pub fn from_headers(headers: &HeaderMap, header_name: &HeaderName) -> String {
    headers
        .get(header_name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string())
}

/// Echoes the request ID back to the caller so log records can be correlated with responses.
pub fn set_header<B>(response: &mut Response<B>, header_name: &HeaderName, request_id: &str) {
    if let Ok(value) = HeaderValue::from_str(request_id) {
        response.headers_mut().insert(header_name, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_header() -> HeaderName {
        HeaderName::from_static(REQUEST_ID_HEADER)
    }

    #[test]
    fn parses_header_name() {
        assert_eq!(parse_header_name("X-Correlation-Id").unwrap(), "x-correlation-id");
        assert!(parse_header_name("invalid header").is_err());
    }

    #[test]
    fn uses_client_provided_request_id() {
        let mut headers = HeaderMap::new();
        headers.insert(default_header(), "  client-id-123  ".parse().unwrap());

        assert_eq!(from_headers(&headers, &default_header()), "client-id-123");
    }

    #[test]
    fn uses_configured_header_name() {
        let header = parse_header_name("X-Correlation-Id").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header.clone(), "custom-id-123".parse().unwrap());

        assert_eq!(from_headers(&headers, &header), "custom-id-123");
    }

    #[test]
    fn generates_request_id_when_header_is_missing_or_blank() {
        assert!(Uuid::parse_str(&from_headers(&HeaderMap::new(), &default_header())).is_ok());

        let mut headers = HeaderMap::new();
        headers.insert(default_header(), "   ".parse().unwrap());
        assert!(Uuid::parse_str(&from_headers(&headers, &default_header())).is_ok());

        let mut headers = HeaderMap::new();
        headers.insert(default_header(), HeaderValue::from_bytes(&[0xff]).unwrap());
        assert!(Uuid::parse_str(&from_headers(&headers, &default_header())).is_ok());
    }

    #[test]
    fn echoes_request_id_in_response() {
        let mut response = Response::new(());
        set_header(&mut response, &default_header(), "client-id-123");

        assert_eq!(response.headers()[REQUEST_ID_HEADER], "client-id-123");
    }

    #[test]
    fn replaces_existing_response_header() {
        let mut response = Response::new(());
        response
            .headers_mut()
            .insert(default_header(), "stale-id".parse().unwrap());

        set_header(&mut response, &default_header(), "fresh-id");

        assert_eq!(response.headers()[REQUEST_ID_HEADER], "fresh-id");
    }

    #[test]
    fn invalid_request_id_is_not_written_to_response() {
        let mut response = Response::new(());
        response
            .headers_mut()
            .insert(default_header(), "original-id".parse().unwrap());

        set_header(&mut response, &default_header(), "invalid\nvalue");

        assert_eq!(response.headers()[REQUEST_ID_HEADER], "original-id");
    }

    #[test]
    fn uses_first_value_when_header_is_repeated() {
        let mut headers = HeaderMap::new();
        headers.append(default_header(), "first-id".parse().unwrap());
        headers.append(default_header(), "second-id".parse().unwrap());

        assert_eq!(from_headers(&headers, &default_header()), "first-id");
    }
}
