package quic

import "core:testing"

@(test)
server_conn_owns_its_source_id :: proc(t: ^testing.T) {
	c := new(Server_Conn)
	defer free(c)
	c.scid = [SERVER_CID_LEN]u8 {
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
	}
	testing.expect(t, server_conn_owns(c, c.scid[:], .Initial))
	testing.expect(t, !server_conn_owns(c, []u8{9}, .Initial))
	testing.expect(t, !server_conn_owns(nil, c.scid[:], .Initial))

	c.odcid_len = copy(c.odcid[:], []u8{9, 8, 7, 6, 5, 4, 3, 2})
	testing.expect(t, server_conn_owns(c, c.odcid[:c.odcid_len], .Initial))
	testing.expect(t, !server_conn_owns(c, c.odcid[:c.odcid_len], .Handshake))

	admission: Retry_Admission
	testing.expect(t, !admission.validated && !admission.refused)
}
