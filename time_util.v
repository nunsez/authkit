module authkit

import time

// now_iso formats a timestamp the way the store persists it: ISO-8601 UTC with
// microseconds.
pub fn now_iso(t time.Time) string {
	return t.local_to_utc().format_rfc3339_micro()
}

// parse_timestamp accepts the RFC3339/ISO-8601 forms found in stored rows. A
// value that does not parse is an invalid_timestamp, so a caller can tell data
// corruption from a store that could not answer.
pub fn parse_timestamp(s string) !time.Time {
	if s == '' {
		return invalid_timestamp(s, 'empty timestamp')
	}
	normalized := s.replace(' ', 'T')
	if normalized.ends_with('Z') || normalized.contains('+') {
		return time.parse_rfc3339(normalized) or { return invalid_timestamp(s, err.msg()) }
	}
	return time.parse_iso8601(normalized) or { return invalid_timestamp(s, err.msg()) }
}

fn invalid_timestamp(value string, detail string) IError {
	return IError(Error{
		kind:   .invalid_timestamp
		detail: 'cannot parse "${value}": ${detail}'
	})
}
