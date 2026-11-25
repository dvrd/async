package http3
import "core:os"
import "core:testing"

// Linux matrices must name their owned HTTP3-capable curl explicitly. Missing
// peer evidence is a reported failure, never a skipped successful protocol test.
@(private)
owned_curl_path :: proc(t: ^testing.T, buffer: []u8) -> string {
	path := os.get_env_buf(buffer, "WEBTOOLS_HTTP3_CURL")

	if len(path) > 0 {
		return path
	}

	when ODIN_OS == .Darwin {
		return "/opt/homebrew/opt/curl/bin/curl"
	}

	testing.expect(t, false, "owned HTTP3 peer missing: set WEBTOOLS_HTTP3_CURL to an HTTP3-capable curl executable")

	return ""
}
