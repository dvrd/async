#+private
package tls

import "base:intrinsics"
import "base:runtime"
import "core:crypto"
import "core:crypto/aead"
import "core:crypto/ecdh"
import "core:crypto/hash"
import "core:crypto/hkdf"
import "core:crypto/hmac"
import "core:crypto/mlkem"
import "core:crypto/x509"
import "core:encoding/endian"
import "core:encoding/hex"
import "core:fmt"
import "core:io"
import "core:net"
import "core:os"
import "core:slice"

TLS10_PROTOCOL_VERSION : u16 : 0x0301
TLS12_PROTOCOL_VERSION : u16 : 0x0303
TLS13_PROTOCOL_VERSION : u16 : 0x0304

TLS_RECORD_HEADER_SIZE :: 1 + 2 + 2

TLS13_MAX_RECORD_SIZE   :: 1 << 14
TLS13_AEAD_OVERHEAD     :: 1 + AEAD_TAG_SIZE
TLS13_MAX_AEAD_OVERHEAD :: 255
TLS13_MAX_PAYLOAD_SIZE  :: TLS13_MAX_RECORD_SIZE - TLS_RECORD_HEADER_SIZE

RANDOM_SIZE            :: 32
LEGACY_SESSION_ID_SIZE :: 32

@(rodata)
HELLO_RETRY_REQUEST_RANDOM := []byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

@(rodata)
CERTIFICATE_VERIFY_PREFIX := [64]byte{
	0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
	0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
	0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
	0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
	0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
	0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
	0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
	0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
}

@(rodata)
SERVER_CERTIFICATE_VERIFY_PREFIX := [34]byte{
	// "TLS 1.3, server CertificateVerify\0"
	0x54, 0x4c, 0x53, 0x20, 0x31, 0x2e, 0x33, 0x2c,
	0x20, 0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0x20,
	0x43, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63,
	0x61, 0x74, 0x65, 0x56, 0x65, 0x72, 0x69, 0x66,
	0x79, 0x00,
}

Content_Type :: enum u8 {
	Invalid            = 0,
	Alert              = 21,
	Change_Cipher_Spec = 20,
	Handshake          = 22,
	Application_Data   = 23,
}

Alert_Level :: enum u8 {
	Warning = 1,
	Fatal   = 2,
}

Alert_Description :: enum u8 {
	Close_Notify                        = 0,   // Warning
	Unexpected_Message                  = 10,  // Fatal
	Bad_Record_Mac                      = 20,  // Fatal
	Decryption_Failed_RESERVED          = 21,
	Record_Overflow                     = 22,  // Fatal
	Decompression_Failure_RESERVED      = 30,
	Handshake_Failure                   = 40,  // Fatal
	No_Certificate_RESERVED             = 41,
	Bad_Certificate                     = 42,  // Fatal
	Unsupported_Certificate             = 43,  // Fatal
	Certificate_Revoked                 = 44,  // Fatal
	Certificate_Expired                 = 45,  // Fatal
	Certificate_Unknown                 = 46,  // Fatal
	Illegal_Parameter                   = 47,  // Fatal
	Unknown_Ca                          = 48,  // Fatal
	Access_Denied                       = 49,  // Fatal
	Decode_Error                        = 50,  // Fatal
	Decrypt_Error                       = 51,  // Fatal
	Export_Restriction_RESERVED         = 60,
	Protocol_Version                    = 70,  // Fatal
	Insufficient_Security               = 71,  // Fatal
	Internal_Error                      = 80,  // Fatal
	Inappropriate_Fallback              = 86,  // Fatal
	User_Canceled                       = 90,  // Warning
	Missing_Extension                   = 109, // Fatal
	No_Renegotiation_RESERVED           = 100,
	Unsupported_Extension               = 110, // Fatal
	Certificate_Unobtainable_RESERVED   = 111,
	Unrecognized_Name                   = 112, // Fatal
	Bad_Certificate_Status_Response     = 113, // Fatal
	Bad_Certificate_Hash_Value_RESERVED = 114,
	Unknown_Psk_Identity                = 115, // Fatal (optional, use Decrypt_Error)
	Certificate_Required                = 116, // Fatal
	General_Error                       = 117, // Fatal
	No_Application_Protocol             = 120, // Fatal
}

Handshake_Type :: enum u8 {
	Hello_Request_RESERVED        = 0,
	Client_Hello                  = 1,
	Server_Hello                  = 2,
	Hello_Verify_Request_RESERVED = 3,
	New_Session_Ticket            = 4,
	End_Of_Early_Data             = 5,
	Hello_Retry_Request_RESERVED  = 6,
	Encrypted_Extensions          = 8,
	Certificate                   = 11,
	Server_Key_Exchange_RESERVED  = 12,
	Certificate_Request           = 13,
	Server_Hello_Done_RESERVED    = 14,
	Certificate_Verify            = 15,
	Client_Key_Exchange_RESERVED  = 16,
	Finished                      = 20,
	Certificate_Url_RESERVED      = 21,
	Certificate_Dtatus_RESERVED   = 22,
	Supplemental_Data_RESERVED    = 23,
	Key_Update                    = 24,
	Message_Hash                  = 254,
}

Extension_Type :: enum u16 {
	Server_Name                            = 0,  // RFC 6066, 9261
	Status_Request                         = 5,  // RFC 6066, 9846
	Supported_Groups                       = 10, // RFC 7919, 9846
	Signature_Algorithms                   = 13, // RFC 9846
	Use_Srtp                               = 14, // RFC 5764
	Heartbeat                              = 15, // RFC 6520
	Application_Layer_Protocol_Negotiation = 16, // RFC 7301
	Client_Certificate_Type                = 19, // RFC 7250
	Server_Certificate_Type                = 20, // RFC 7250
	Padding                                = 21, // RFC 7685
	Compress_Certificate                   = 27, // RFC 8879
	Record_Size_Limit                      = 28, // RFC 8449
	Delegated_Credential                   = 34, // RFC 9345
	Supported_Ekt_Ciphers                  = 39, // RFC 8870
	Pre_Shared_Key                         = 41, // RFC 9846
	Early_Data                             = 42, // RFC 9846
	Supported_Versions                     = 43, // RFC 9846
	Cookie                                 = 44, // RFC 9846
	Psk_Key_Exchange_Modes                 = 45, // RFC 9846
	Certificate_Authorities                = 47, // RFC 9846
	Oid_Filters                            = 48, // RFC 9846
	Post_Handshake_Auth                    = 49, // RFC 9846
	Signature_Algorithms_Cert              = 50, // RFC 9846
	Key_Share                              = 51, // RFC 9846
	Transparency_Info                      = 52, // RFC 9162
	External_Id_Hash                       = 55, // RFC 8844
	External_Session_Id                    = 56, // RFC 8844
	Quic_Transport_Parameters              = 57, // RFC 9001
	Ticket_Request                         = 58, // RFC 9149
	Ech_Outer_Extensions                   = 64768, // RFC 9849
	Encrypted_Client_Hello                 = 65037, // RFC 9849

	// TLS 1.2
	Ec_Point_Formats                       = 11,    // RFC 8422
	Renegotiaton_Info                      = 65281, // RFC 5746
}

Key_Update_Request :: enum u8 {
	Update_Not_Requested = 0,
	Update_Requested     = 1,
}

Name_Type :: enum u8 {
	Host_Name = 0,
}

@(rodata)
PROTOCOL_ERROR_TO_ALERT := [Protocol_Error]Alert_Description{
	.None                            = .General_Error,
	.Close_Notify                    = .Close_Notify,
	.Unexpected_Message              = .Unexpected_Message,
	.Bad_Record_Mac                  = .Bad_Record_Mac,
	.Record_Overflow                 = .Record_Overflow,
	.Handshake_Failure               = .Handshake_Failure,
	.Bad_Certificate                 = .Bad_Certificate,
	.Unsupported_Certificate         = .Unsupported_Certificate,
	.Certificate_Revoked             = .Certificate_Revoked,
	.Certificate_Expired             = .Certificate_Expired,
	.Certificate_Unknown             = .Certificate_Unknown,
	.Illegal_Parameter               = .Illegal_Parameter,
	.Unknown_Ca                      = .Unknown_Ca,
	.Access_Denied                   = .Access_Denied,
	.Decode_Error                    = .Decode_Error,
	.Decrypt_Error                   = .Decrypt_Error,
	.Protocol_Version                = .Protocol_Version,
	.Insufficient_Security           = .Insufficient_Security,
	.Internal_Error                  = .Internal_Error,
	.Inappropriate_Fallback          = .Inappropriate_Fallback,
	.User_Canceled                   = .User_Canceled,
	.Missing_Extension               = .Missing_Extension,
	.Unsupported_Extension           = .Unsupported_Extension,
	.Unrecognized_Name               = .Unrecognized_Name,
	.Bad_Certificate_Status_Response = .Bad_Certificate_Status_Response,
	.Unknown_Psk_Identity            = .Unknown_Psk_Identity,
	.Certificate_Required            = .Certificate_Required,
	.General_Error                   = .General_Error,
	.No_Application_Protocol         = .No_Application_Protocol,
}

@(rodata)
ALERT_TO_ERROR := #sparse [Alert_Description]Error {
	.Close_Notify                    = Protocol_Error.Close_Notify,
	.Unexpected_Message              = Protocol_Error.Unexpected_Message,
	.Bad_Record_Mac                  = Protocol_Error.Bad_Record_Mac,
	.Record_Overflow                 = Protocol_Error.Record_Overflow,
	.Handshake_Failure               = Protocol_Error.Handshake_Failure,
	.Bad_Certificate                 = Protocol_Error.Bad_Certificate,
	.Unsupported_Certificate         = Protocol_Error.Unsupported_Certificate,
	.Certificate_Revoked             = Protocol_Error.Certificate_Revoked,
	.Certificate_Expired             = Protocol_Error.Certificate_Expired,
	.Certificate_Unknown             = Protocol_Error.Certificate_Unknown,
	.Illegal_Parameter               = Protocol_Error.Illegal_Parameter,
	.Unknown_Ca                      = Protocol_Error.Unknown_Ca,
	.Access_Denied                   = Protocol_Error.Access_Denied,
	.Decode_Error                    = Protocol_Error.Decode_Error,
	.Decrypt_Error                   = Protocol_Error.Decrypt_Error,
	.Protocol_Version                = Protocol_Error.Protocol_Version,
	.Insufficient_Security           = Protocol_Error.Insufficient_Security,
	.Internal_Error                  = Protocol_Error.Internal_Error,
	.Inappropriate_Fallback          = Protocol_Error.Inappropriate_Fallback,
	.User_Canceled                   = Protocol_Error.User_Canceled,
	.Missing_Extension               = Protocol_Error.Missing_Extension,
	.Unsupported_Extension           = Protocol_Error.Unsupported_Extension,
	.Unrecognized_Name               = Protocol_Error.Unrecognized_Name,
	.Bad_Certificate_Status_Response = Protocol_Error.Bad_Certificate_Status_Response,
	.Unknown_Psk_Identity            = Protocol_Error.Unknown_Psk_Identity,
	.Certificate_Required            = Protocol_Error.Certificate_Required,
	.General_Error                   = Protocol_Error.General_Error,
	.No_Application_Protocol         = Protocol_Error.No_Application_Protocol,

	// TLS 1.2
	.Decryption_Failed_RESERVED          = Protocol_Error.General_Error,
	.Decompression_Failure_RESERVED      = Protocol_Error.General_Error,
	.No_Certificate_RESERVED             = Protocol_Error.General_Error,
	.Export_Restriction_RESERVED         = Protocol_Error.General_Error,
	.No_Renegotiation_RESERVED           = Protocol_Error.General_Error,
	.Certificate_Unobtainable_RESERVED   = Protocol_Error.General_Error,
	.Bad_Certificate_Hash_Value_RESERVED = Protocol_Error.General_Error,
}

@(rodata)
CIPHER_SUITE_AEAD := [Cipher_Suite]aead.Algorithm {
	.TLS_AES_128_GCM_SHA256       = .AES_GCM_128,
	.TLS_AES_256_GCM_SHA384       = .AES_GCM_256,
	.TLS_CHACHA20_POLY1305_SHA256 = .CHACHA20POLY1305,
}

@(rodata)
CIPHER_SUITE_HASH := [Cipher_Suite]hash.Algorithm {
	.TLS_AES_128_GCM_SHA256       = .SHA256,
	.TLS_AES_256_GCM_SHA384       = .SHA384,
	.TLS_CHACHA20_POLY1305_SHA256 = .SHA256,
}

@(rodata)
SIGNATURE_SCHEME_HASH := #sparse [Signature_Scheme]hash.Algorithm {
	.Rsa_Pkcs1_Sha256 = .SHA256,
	.Rsa_Pkcs1_Sha384 = .SHA384,
	.Rsa_Pkcs1_Sha512 = .SHA512,

	.Ecdsa_Secp256r1_Sha256 = .SHA256,
	.Ecdsa_Secp384r1_Sha384 = .SHA384,
	// .Ecdsa_Secp521r1_Sha512 = .SHA512,

	.Rsa_Pss_Rsae_Sha256 = .SHA256,
	.Rsa_Pss_Rsae_Sha384 = .SHA384,
	.Rsa_Pss_Rsae_Sha512 = .SHA512,

	.Ed25519 = .Invalid,
	// .Ed448   = .Invalid,

	.Rsa_Pss_Pss_Sha256 = .SHA256,
	.Rsa_Pss_Pss_Sha384 = .SHA384,
	.Rsa_Pss_Pss_Sha512 = .SHA512,

	.Rsa_Pkcs1_Sha1 = .Invalid,
	.Ecdsa_Sha1     = .Invalid,
}

@(rodata)
SIGNATURE_SCHEME_TO_X509_PUBLIC_KEY := #sparse [Signature_Scheme]x509.Public_Key_Algorithm {
	.Rsa_Pkcs1_Sha256 = .RSA,
	.Rsa_Pkcs1_Sha384 = .RSA,
	.Rsa_Pkcs1_Sha512 = .RSA,

	.Ecdsa_Secp256r1_Sha256 = .ECDSA_P256,
	.Ecdsa_Secp384r1_Sha384 = .ECDSA_P384,
	// .Ecdsa_Secp521r1_Sha512 = .ECDSA_P521,

	.Rsa_Pss_Rsae_Sha256 = .RSA,
	.Rsa_Pss_Rsae_Sha384 = .RSA,
	.Rsa_Pss_Rsae_Sha512 = .RSA,

	.Ed25519 = .Ed25519,
	// .Ed448   = .Invalid,

	.Rsa_Pss_Pss_Sha256 = .RSA,
	.Rsa_Pss_Pss_Sha384 = .RSA,
	.Rsa_Pss_Pss_Sha512 = .RSA,

	.Rsa_Pkcs1_Sha1 = .Unknown,
	.Ecdsa_Sha1     = .Unknown,
}

@(rodata)
CERTIFICATE_FORBIDDEN_EXTENSIONS := #sparse [Extension_Type]bool {
	.Signature_Algorithms      = false, // RFC 9846
	.Status_Request            = false, // RFC 6066, 9846
	.Compress_Certificate      = false, // RFC 8879
	.Delegated_Credential      = false, // RFC 9345
	.Certificate_Authorities   = false, // RFC 9846
	.Oid_Filters               = false, // RFC 9846
	.Signature_Algorithms_Cert = false, // RFC 9846
	.Transparency_Info         = false, // RFC 9162

	.Server_Name                            = true,  // RFC 6066, 9261
	.Supported_Groups                       = true, // RFC 7919, 9846
	.Use_Srtp                               = true, // RFC 5764
	.Heartbeat                              = true, // RFC 6520
	.Application_Layer_Protocol_Negotiation = true, // RFC 7301
	.Client_Certificate_Type                = true, // RFC 7250
	.Server_Certificate_Type                = true, // RFC 7250
	.Padding                                = true, // RFC 7685
	.Record_Size_Limit                      = true, // RFC 8449
	.Supported_Ekt_Ciphers                  = true, // RFC 8870
	.Pre_Shared_Key                         = true, // RFC 9846
	.Early_Data                             = true, // RFC 9846
	.Supported_Versions                     = true, // RFC 9846
	.Cookie                                 = true, // RFC 9846
	.Psk_Key_Exchange_Modes                 = true, // RFC 9846
	.Post_Handshake_Auth                    = true, // RFC 9846
	.Key_Share                              = true, // RFC 9846
	.External_Id_Hash                       = true, // RFC 8844
	.External_Session_Id                    = true, // RFC 8844
	.Quic_Transport_Parameters              = true, // RFC 9001
	.Ticket_Request                         = true, // RFC 9149
	.Ech_Outer_Extensions                   = true, // RFC 9849
	.Encrypted_Client_Hello                 = true, // RFC 9849

	// TLS 1.2
	.Ec_Point_Formats                       = true, // RFC 8422
	.Renegotiaton_Info                      = true, // RFC 5746
}

@(rodata)
ALPN_STRINGS := [Alpn_Protocols]string {
	.None                = "",
	.Http_0_9            = "http/0.9",
	.Http_1_0            = "http/1.0",
	.Http_1_1            = "http/1.1",
	.Spdy_1              = "spdy/1",
	.Spdy_2              = "spdy/2",
	.Spdy_3              = "spdy/3",
	.Turn                = "stun.turn",
	.Stun                = "stun.nat-discovery",
	.Http_2              = "h2",
	// Http_2_Tcp        = "h2c", (Not valid for TLS ALPN)
	.Webrtc              = "webrtc",
	.Confidential_Webrtc = "c-webrtc",
	.Ftp                 = "ftp",
	.Imap                = "imap",
	.Pop3                = "pop3",
	.Managesieve         = "managesieve",
	.Coap_Tls            = "coap",
	.Coap_Dtls           = "co",
	.Xmpp_Client         = "xmpp-client",
	.Xmpp_Server         = "xmpp-server",
	.Acme_Tls_1          = "acme-tls/1",
	.Mqtt                = "mqtt",
	.Dot                 = "dot",
	.Ntske_1             = "ntske/1",
	.Sunrpc              = "sunrpc",
	.Http_3              = "h3",
	.Smb2                = "smb",
	.Irc                 = "irc",
	.Nntp_Reading        = "nntp",
	.Nntp_Transit        = "nnsp",
	.Doq                 = "doq",
	.Sip                 = "sip/2",
	.Tds_8_0             = "tds/8.0",
	.Dicom               = "dicom",
	.Postgresql          = "postgresql",
	.Radius_1_0          = "radius/1.0",
	.Radius_1_1          = "radius/1.1",
	.Npmp_Control        = "netperfmeter/control",
	.Npmp_Data           = "netperfmeter/data",
	.N_Pamp              = "n-pamp/2",
	.Eoq                 = "EoQ",
	.Snif_Over_Quic      = "snifq/1",
}

@(require_results)
alert_to_error :: proc(level: Alert_Level, alert: Alert_Description) -> Error {
	switch level {
	case .Warning, .Fatal:
	case:
		return Protocol_Error.Decode_Error
	}

	return ALERT_TO_ERROR[alert]
}

@(require_results)
error_to_alert :: proc(err: Error) -> Alert_Description {
	if proto_err, ok := err.(Protocol_Error); ok {
		return PROTOCOL_ERROR_TO_ALERT[proto_err]
	}

	return .Internal_Error
}

@(require_results)
alert_to_level :: proc(alert: Alert_Description) -> Alert_Level {
	#partial switch alert {
	case .Close_Notify, .User_Canceled:
		return .Warning
	case:
		return .Fatal
	}
}

Cipher_Suite :: enum u16 {
	// TLS 1.3
	TLS_AES_128_GCM_SHA256       = 0x1301,
	TLS_AES_256_GCM_SHA384       = 0x1302,
	TLS_CHACHA20_POLY1305_SHA256 = 0x1303,

	// TLS_AES_128_CCM_SHA256   {0x13,0x04}
	// TLS_AES_128_CCM_8_SHA256 {0x13, 0x05}
}

Signature_Scheme :: enum u16 {
	// RSASSA-PKCS1-v1_5 algorithms
	Rsa_Pkcs1_Sha256 = 0x0401,
	Rsa_Pkcs1_Sha384 = 0x0501,
	Rsa_Pkcs1_Sha512 = 0x0601,

	// ECDSA algorithms
	Ecdsa_Secp256r1_Sha256 = 0x0403,
	Ecdsa_Secp384r1_Sha384 = 0x0503,
	// Ecdsa_Secp521r1_Sha512 = 0x0603,

	// RSASSA-PSS algorithms with public key OID rsaEncryption
	Rsa_Pss_Rsae_Sha256 = 0x0804,
	Rsa_Pss_Rsae_Sha384 = 0x0805,
	Rsa_Pss_Rsae_Sha512 = 0x0806,

	// EdDSA algorithms (Not allowed by CAB forum)
	Ed25519 = 0x0807,
	// Ed448   = 0x0808,

	// RSASSA-PSS algorithms with public key OID RSASSA-PSS
	Rsa_Pss_Pss_Sha256 = 0x0809,
	Rsa_Pss_Pss_Sha384 = 0x080A,
	Rsa_Pss_Pss_Sha512 = 0x080B,

	// Legacy algorithms (Prohibited in CertificateVerify)
	Rsa_Pkcs1_Sha1 = 0x0201,
	Ecdsa_Sha1     = 0x0203,

	// Reserved Code Points
	// obsolete_RESERVED(0x0000..0x0200),
	// dsa_sha1_RESERVED(0x0202),
	// obsolete_RESERVED(0x0204..0x0400),
	// dsa_sha256_RESERVED(0x0402),
	// obsolete_RESERVED(0x0404..0x0500),
	// dsa_sha384_RESERVED(0x0502),
	// obsolete_RESERVED(0x0504..0x0600),
	// dsa_sha512_RESERVED(0x0602),
	// obsolete_RESERVED(0x0604..0x06FF),
	// private_use(0xFE00..0xFFFF),
}

Named_Group :: enum u16 {
	Unallocated_RESERVED = 0x0000,

	// Elliptic Curve Groups (ECDHE)
	// obsolete_RESERVED(0x0001..0x0016),
	Secp256r1 = 0x0017,
	Secp384r1 = 0x0018,
	// secp521r1(0x0019),
	// obsolete_RESERVED(0x001A..0x001C),
	X25519 = 0x001D,
	X448   = 0x001E,

	// Finite Field Groups (DHE)
	// ffdhe2048(0x0100),
	// ffdhe3072(0x0101),
	// ffdhe4096(0x0102),
	// ffdhe6144(0x0103),
	// ffdhe8192(0x0104),

	// PQ/T Hybrid Key Agreement (RFC 10024)
	X25519MLKEM768     = 0x11EC,
	// SecP256r1MLKEM768(0x11EB),
	// SecP384r1MLKEM1024(0x11ED),

	// Reserved Code Points
	// ffdhe_private_use(0x01FC..0x01FF),
	// ecdhe_private_use(0xFE00..0xFEFF),
	// obsolete_RESERVED(0xFF01..0xFF02),
}

@(rodata)
SIGNATURE_SCHEMES := []Signature_Scheme{
	.Ed25519,
	.Ecdsa_Secp256r1_Sha256,
	.Ecdsa_Secp384r1_Sha384,

	.Rsa_Pss_Rsae_Sha256,
	.Rsa_Pss_Pss_Sha256,
	.Rsa_Pss_Rsae_Sha256,
	.Rsa_Pkcs1_Sha256,

	.Rsa_Pss_Pss_Sha384,
	.Rsa_Pss_Rsae_Sha384,
	.Rsa_Pkcs1_Sha384,

	.Rsa_Pss_Pss_Sha512,
	.Rsa_Pss_Rsae_Sha512,
	.Rsa_Pkcs1_Sha512,
}

@(rodata)
SUPPORTED_GROUPS := []Named_Group {
	.X25519MLKEM768,
	.X448,
	.Secp384r1,
	.X25519,
	.Secp256r1,
}

@(rodata)
CIPHER_SUITES_HW_AES := []Cipher_Suite {
	.TLS_AES_256_GCM_SHA384,
	.TLS_CHACHA20_POLY1305_SHA256,
	.TLS_AES_128_GCM_SHA256,
}

@(rodata)
CIPHER_SUITES := []Cipher_Suite {
	.TLS_CHACHA20_POLY1305_SHA256,
	.TLS_AES_256_GCM_SHA384,
	.TLS_AES_128_GCM_SHA256,
}

// Everyone is doomed to re-implement `mbuf`/`sk_buf` in one form or
// another, and we are no different.

Buffer :: struct {
	b:   []byte,
	off: int,
	idx: int,
}

buffer_init :: proc(buf: ^Buffer, backing: []u8, pre_filled := false) {
	buf.b = backing
	buf.off = pre_filled ? len(backing) : 0
	buf.idx = 0
}

buffer_make :: proc(buf: ^Buffer, n: int, allocator: runtime.Allocator) -> Error {
	buffer_clear(buf)
	buf.b = make([]byte, n, allocator) or_return
	return nil
}

buffer_delete :: proc(buf: ^Buffer, allocator: runtime.Allocator) {
	delete(buf.b, allocator)
	buf.b = nil
	buffer_clear(buf)
}

buffer_clear :: proc(buf: ^Buffer) {
	buf.off = 0
	buf.idx = 0
}

buffer_sanitize :: proc(buf: ^Buffer) {
	crypto.zero_explicit(raw_data(buf.b), len(buf.b))
	buffer_clear(buf)
}

@(require_results)
buffer_len :: proc(buf: ^Buffer) -> int {
	return buf.off
}

@(require_results)
buffer_unread_len :: proc(buf: ^Buffer) -> int {
	return buf.off - buf.idx
}

@(require_results)
buffer_available :: proc(buf: ^Buffer) -> int {
	return len(buf.b) - buf.off
}

@(require_results)
buffer_bytes :: proc(buf: ^Buffer) -> []byte {
	return buf.b[:buf.off]
}

@(require_results)
buffer_unread_bytes :: proc(buf: ^Buffer) -> []byte {
	return buf.b[buf.idx:buf.off]
}

@(require_results)
buffer_bytes_at :: proc(buf: ^Buffer, idx: int) -> []byte {
	ensure(idx < buf.off, "tls: out-of-bounds read")
	return buf.b[idx:buf.off]
}

@(require_results)
buffer_trim :: proc(buf: ^Buffer, n: int) -> io.Error {
	if n < 0 || buf.off < n {
		return io.Error.Short_Buffer
	}
	buf.off -= n
	buf.idx = min(buf.off, buf.idx)

	return nil
}

buffer_trim_read :: proc(buf: ^Buffer) {
	if buf.off == buf.idx {
		buffer_clear(buf)
		return
	}

	unread := buffer_unread_bytes(buf)
	buf.off = len(unread)
	buf.idx = 0
	copy(buf.b, unread)
}

@(require_results)
buffer_check_write :: #force_inline proc(buf: ^Buffer, sz: int) -> io.Error {
	if sz < 0 || len(buf.b) < buf.off + sz {
		return io.Error.Short_Buffer
	}
	return nil
}

buffer_unchecked_write_u8 :: #force_inline proc(buf: ^Buffer, i: u8) {
	#no_bounds_check buf.b[buf.off] = i
	buf.off += 1
}

buffer_unchecked_write_u16 :: #force_inline proc(buf: ^Buffer, i: u16) {
	endian.unchecked_put_u16be(buf.b[buf.off:], i)
	buf.off += 2
}

buffer_unchecked_write_u24 :: #force_inline proc(buf: ^Buffer, i: int) {
	endian.unchecked_put_unsigned_be(buf.b[buf.off:], u64(i), 24)
	buf.off += 3
}

buffer_unchecked_write_u32 :: #force_inline proc(buf: ^Buffer, i: u32) {
	endian.unchecked_put_u32be(buf.b[buf.off:], i)
	buf.off += 4
}

buffer_unchecked_write_bytes :: proc(buf: ^Buffer, b: []byte) {
	n := copy(buf.b[buf.off:], b)
	buf.off += n
}

@(require_results)
buffer_write_u8 :: proc(buf: ^Buffer, i: u8) -> io.Error {
	buffer_check_write(buf, 1) or_return
	buffer_unchecked_write_u8(buf, i)

	return nil
}

@(require_results)
buffer_write_u16 :: proc(buf: ^Buffer, i: u16) -> io.Error {
	buffer_check_write(buf, 2) or_return
	buffer_unchecked_write_u16(buf, i)

	return nil
}

@(require_results)
buffer_write_u24 :: proc(buf: ^Buffer, i: int) -> io.Error {
	buffer_check_write(buf, 3) or_return
	if i >= 1 << 24 || i < 0 {
		return io.Error.Unknown
	}

	buffer_unchecked_write_u24(buf, i)

	return nil
}

@(require_results)
buffer_write_u32 :: proc(buf: ^Buffer, i: u32) -> io.Error {
	buffer_check_write(buf, 4) or_return
	buffer_unchecked_write_u32(buf, i)

	return nil
}

@(require_results)
buffer_write_zeroes :: proc(buf: ^Buffer, n: int) -> io.Error {
	buffer_check_write(buf, n) or_return

	intrinsics.mem_zero(raw_data(buf.b[buf.off:]), n)
	buf.off += n

	return nil
}

@(require_results)
buffer_write_bytes :: proc(buf: ^Buffer, b: []byte) -> io.Error {
	n := len(b)
	buffer_check_write(buf, n) or_return

	copy(buf.b[buf.off:], b)
	buf.off += n

	return nil
}

@(require_results)
buffer_write_opaque_bytes :: proc(buf: ^Buffer, b: []byte, $LEN_BYTES: int) -> io.Error {
	n := len(b)
	buffer_check_write(buf, LEN_BYTES + n) or_return

	switch LEN_BYTES {
	case 1:
		if n > int(max(u8)) {
			return io.Error.Buffer_Full
		}
		buffer_write_u8(buf, u8(n)) or_return
	case 2:
		if n > int(max(u16)) {
			return io.Error.Buffer_Full
		}
		buffer_write_u16(buf, u16(n)) or_return
	case:
		// We write no individual field that exceeds 2^16-1 bytes.
		return io.Error.Unsupported
	}

	copy(buf.b[buf.off:], b)
	buf.off += n

	return nil
}

@(require_results)
buffer_write_opaque_u16s :: proc(buf: ^Buffer, d: []u16, $LEN_BYTES: int) -> io.Error {
	n := len(d) * 2
	buffer_check_write(buf, LEN_BYTES + n) or_return

	switch LEN_BYTES {
	case 1:
		if n > int(max(u8)) {
			return io.Error.Buffer_Full
		}
		buffer_write_u8(buf, u8(n)) or_return
	case 2:
		if n > int(max(u16)) {
			return io.Error.Buffer_Full
		}
		buffer_write_u16(buf, u16(n)) or_return
	case:
		// We write no individual field that exceeds 2^16-1 bytes.
		return io.Error.Unsupported
	}

	for v in d {
		endian.unchecked_put_u16be(buf.b[buf.off:], v)
		buf.off += 2
	}

	return nil
}

@(require_results)
buffer_write_recv :: proc(buf: ^Buffer, sock: net.TCP_Socket, n: int) -> (err: Error) {
	if n == 0 {
		return
	}
	buffer_check_write(buf, n) or_return

	for i := 0; i < n; {
		i += net.recv_tcp(sock, buf.b[buf.off+i:buf.off+n]) or_return
	}
	buf.off += n

	return
}

@(require_results)
buffer_pullup :: proc(buf, src: ^Buffer) -> Error {
	return buffer_write_bytes(buf, buffer_unread_bytes(src))
}

@(require_results)
buffer_send :: proc(buf: ^Buffer, sock: net.TCP_Socket) -> (err: Error) {
	b := buffer_bytes(buf)
	n := len(b)

	if n == 0 {
		return nil
	}

	for i := 0; i < n; {
		i += net.send_tcp(sock, b[i:]) or_return
	}
	return
}

@(require_results)
buffer_unchecked_read_u8 :: #force_inline proc(buf: ^Buffer) -> (v: u8) {
	v = buf.b[buf.idx]
	buf.idx += 1
	return
}

@(require_results)
buffer_unchecked_read_u16 :: #force_inline proc(buf: ^Buffer) -> (v: u16) {
	v = endian.unchecked_get_u16be(buf.b[buf.idx:])
	buf.idx += 2
	return
}

@(require_results)
buffer_unchecked_read_u24 :: #force_inline proc(buf: ^Buffer) -> (v: int) {
	v = int(endian.unchecked_get_unsigned_be(buf.b[buf.idx:], 24))
	buf.idx += 3
	return
}

buffer_unchecked_read_bytes :: #force_inline proc(buf: ^Buffer, dst: []byte) {
	l := len(dst)
	copy(dst, buf.b[buf.idx:])
	buf.idx += l

	return
}

@(require_results)
buffer_unchecked_read_skip :: #force_inline proc(buf: ^Buffer, n: int) -> (dst: []byte) {
	#no_bounds_check dst = buf.b[buf.idx:buf.idx+n]
	buf.idx += n

	return
}

@(private="file", require_results)
buffer_check_read :: #force_inline proc(buf: ^Buffer, sz: int) -> Error {
	if sz < 0 || buf.idx + sz > buf.off {
		return io.Error.Unexpected_EOF
	}
	return nil
}

@(require_results)
buffer_read_u8 :: proc(buf: ^Buffer) -> (v: u8, err: Error) {
	buffer_check_read(buf, 1) or_return
	return buffer_unchecked_read_u8(buf), nil
}

@(require_results)
buffer_read_u16 :: proc(buf: ^Buffer) -> (v: u16, err: Error) {
	buffer_check_read(buf, 2) or_return
	return buffer_unchecked_read_u16(buf), nil
}

@(require_results)
buffer_read_u24 :: proc(buf: ^Buffer) -> (v: int, err: Error) {
	buffer_check_read(buf, 3) or_return
	return buffer_unchecked_read_u24(buf), nil
}

@(require_results)
buffer_read_opaque_bytes :: proc(buf: ^Buffer, $LEN_BYTES: int) -> (dst: []byte, err: Error) {
	buffer_check_read(buf, LEN_BYTES) or_return

	l: int
	switch LEN_BYTES {
	case 1:
		l = int(buffer_unchecked_read_u8(buf))
	case 2:
		l = int(buffer_unchecked_read_u16(buf))
	case 3:
		l = buffer_unchecked_read_u24(buf)
	case:
		// No individual field exceeds 2^24-1 bytes.
		return nil, io.Error.Unsupported
	}

	buffer_check_read(buf, l) or_return

	return buffer_unchecked_read_skip(buf, l), nil
}

AEAD_IV_SIZE  :: 12
AEAD_TAG_SIZE :: 16

@(private="file")
ZEROES: [hash.MAX_DIGEST_SIZE]byte

AEAD_REKEY_SEQ := #partial [aead.Algorithm]u64 {
	.AES_GCM_128      = 1 << 24, // < 2^24.5
	.AES_GCM_256      = 1 << 24, // < 2^24.5
	.CHACHA20POLY1305 = 1 << 63,
}

AEAD_ABORT_SEQ := #partial [aead.Algorithm]u64 {
	.AES_GCM_128      = 23726566, // ~= 2^24.5
	.AES_GCM_256      = 23726566, // ~= 2^24.5
	.CHACHA20POLY1305 = 0,
}

Ephemeral_Keys :: struct {
	supported_groups: []Named_Group,

	x25519_priv:    ecdh.Private_Key,
	x448_priv:      ecdh.Private_Key,
	secp256r1_priv: ecdh.Private_Key,
	secp384r1_priv: ecdh.Private_Key,

	pqt_x25519mlkem768_decaps: mlkem.Decapsulation_Key,
	pqt_x25519_priv:           ecdh.Private_Key,
}

@(require_results)
init_ephemeral_keys :: proc(keys: ^Ephemeral_Keys, supported_groups: []Named_Group) -> bool {
	did_generate: bool
	for group in supported_groups {
		switch group {
		case .Unallocated_RESERVED:
		case .Secp256r1:
			if ecdh.curve(&keys.secp256r1_priv) != .Invalid {
				return false
			}
			if !ecdh.private_key_generate(&keys.secp256r1_priv, .SECP256R1) {
				return false
			}
			did_generate = true
		case .Secp384r1:
			if ecdh.curve(&keys.secp384r1_priv) != .Invalid {
				return false
			}
			if !ecdh.private_key_generate(&keys.secp384r1_priv, .SECP384R1) {
				return false
			}
			did_generate = true
		case .X25519:
			if ecdh.curve(&keys.x25519_priv) != .Invalid {
				return false
			}
			if !ecdh.private_key_generate(&keys.x25519_priv, .X25519) {
				return false
			}
			did_generate = true
		case .X448:
			if ecdh.curve(&keys.x448_priv) != .Invalid {
				return false
			}
			if !ecdh.private_key_generate(&keys.x448_priv, .X448) {
				return false
			}
			did_generate = true
		case .X25519MLKEM768:
			if ecdh.curve(&keys.pqt_x25519_priv) != .Invalid {
				return false
			}
			if !ecdh.private_key_generate(&keys.pqt_x25519_priv, .X25519) {
				return false
			}
			if !mlkem.decapsulation_key_generate(&keys.pqt_x25519mlkem768_decaps, .ML_KEM_768) {
				return false
			}
			did_generate = true
		case:
			return false
		}
	}

	keys.supported_groups = supported_groups

	return did_generate
}

clear_ephemeral_keys :: proc(keys: ^Ephemeral_Keys) {
	crypto.zero_explicit(keys, size_of(Ephemeral_Keys))
}

Handshake_Keys :: struct {
	secret:    [hash.MAX_DIGEST_SIZE]byte,
	zero_hash: [hash.MAX_DIGEST_SIZE]byte,
	hash:      hash.Algorithm,
}

init_handshake_keys :: proc(
	keys:      ^Handshake_Keys,
	hash_algo: hash.Algorithm,
) {
	keys.hash = hash_algo
	zeroes := ZEROES[:hash.DIGEST_SIZES[hash_algo]]
	hash.hash_bytes_to_buffer(hash_algo, nil, keys.zero_hash[:])
	hkdf.extract(hash_algo, zeroes, zeroes, handshake_keys_secret(keys))
}

clear_handshake_keys :: proc(keys: ^Handshake_Keys) {
	crypto.zero_explicit(keys, size_of(Handshake_Keys))
}

update_handshake_keys :: proc(keys: ^Handshake_Keys, entropy: []byte) {
	LABEL_DERIVED :: []byte{'d', 'e', 'r', 'i', 'v', 'e', 'd'}

	secret := handshake_keys_secret(keys)
	empty_transcript_hash := keys.zero_hash[:len(secret)]

	// secret = Derive-Secret(secret, "derived", "")
	err := hkdf_expand_label(keys.hash, secret, LABEL_DERIVED, empty_transcript_hash, secret)
	ensure(err == nil, "tls: HKDF-Expand-Label failed")

	// secret = HKDF-Extract(secret, entropy)
	hkdf.extract(keys.hash, secret, entropy, secret)
}

update_handshake_keys_ephemeral :: proc(
	keys:             ^Handshake_Keys,
	private_keys:     ^Ephemeral_Keys,
	named_group:      Named_Group,
	public_key_bytes: []byte,
) -> bool {
	if !slice.contains(private_keys.supported_groups, named_group) {
		return false
	}

	// This is large enough till we support SecP384r1MLKEM1024.
	shared_secret_buf: [64]byte = ---
	defer crypto.zero_explicit(&shared_secret_buf, size_of(shared_secret_buf))

	public_key: ecdh.Public_Key = ---
	shared_secret: []byte
	#partial switch named_group {
	case .X25519MLKEM768:
		kem_sz := mlkem.CIPHERTEXT_SIZES[.ML_KEM_768]
		ecdh_sz := ecdh.PUBLIC_KEY_SIZES[.X25519]
		if len(public_key_bytes) != kem_sz + ecdh_sz {
			return false
		}

		shared_secret = shared_secret_buf[:]

		kem_secret := shared_secret[:mlkem.SHARED_SECRET_SIZE]
		mlkem.decaps(&private_keys.pqt_x25519mlkem768_decaps, public_key_bytes[:kem_sz], kem_secret) or_return

		ecdh_secret := shared_secret[mlkem.SHARED_SECRET_SIZE:]
		ecdh.public_key_set_bytes(&public_key, .X25519, public_key_bytes[kem_sz:]) or_return
		ecdh.ecdh(&private_keys.pqt_x25519_priv, &public_key, ecdh_secret) or_return
	case .X25519:
		ecdh.public_key_set_bytes(&public_key, .X25519, public_key_bytes) or_return
		shared_secret = shared_secret_buf[:ecdh.SHARED_SECRET_SIZES[.X25519]]
		ecdh.ecdh(&private_keys.x25519_priv, &public_key, shared_secret) or_return
	case .X448:
		ecdh.public_key_set_bytes(&public_key, .X448, public_key_bytes) or_return
		shared_secret = shared_secret_buf[:ecdh.SHARED_SECRET_SIZES[.X448]]
		ecdh.ecdh(&private_keys.x448_priv, &public_key, shared_secret) or_return
	case .Secp256r1:
		ecdh.public_key_set_bytes(&public_key, .SECP256R1, public_key_bytes) or_return
		shared_secret = shared_secret_buf[:ecdh.SHARED_SECRET_SIZES[.SECP256R1]]
		ecdh.ecdh(&private_keys.secp256r1_priv, &public_key, shared_secret) or_return
	case .Secp384r1:
		ecdh.public_key_set_bytes(&public_key, .SECP384R1, public_key_bytes) or_return
		shared_secret = shared_secret_buf[:ecdh.SHARED_SECRET_SIZES[.SECP384R1]]
		ecdh.ecdh(&private_keys.secp384r1_priv, &public_key, shared_secret) or_return
	case:
		return false
	}

	update_handshake_keys(keys, shared_secret)

	return true
}

@(require_results, private="file")
handshake_keys_secret :: proc(keys: ^Handshake_Keys) -> []byte {
	return keys.secret[:hash.DIGEST_SIZES[keys.hash]]
}

@(require_results, private="file")
hkdf_expand_label :: proc(
	hash_algo: hash.Algorithm,
	secret:    []byte,
	label:     []byte,
	ctx:       []byte,
	dst:       []byte,
) -> Error {
	PREFIX_LABEL :: []byte{'t', 'l', 's', '1', '3', ' '}
	MAX_LABEL_SIZE :: 2 + 1 + 255 + 1 + 255

	hkdf_label_buf: [MAX_LABEL_SIZE]byte
	buf: Buffer
	buffer_init(&buf, hkdf_label_buf[:])
	defer buffer_sanitize(&buf)

	buffer_write_u16(&buf, u16(len(dst))) or_return

	l := len(PREFIX_LABEL) + len(label)
	if l > int(max(u8)) {
		return io.Error.Short_Buffer
	}
	buffer_write_u8(&buf, u8(l)) or_return
	buffer_write_bytes(&buf, PREFIX_LABEL) or_return
	buffer_write_bytes(&buf, label) or_return

	buffer_write_opaque_bytes(&buf, ctx, 1) or_return

	hkdf.expand(hash_algo, secret, buffer_bytes(&buf), dst)

	return nil
}

Aead_State :: struct {
	ctx: aead.Context,
	iv:  [AEAD_IV_SIZE]byte,
	seq: u64,
	gen: u64,
}

Connection_Secrets :: struct {
	client_secret: [hash.MAX_DIGEST_SIZE]byte,
	server_secret: [hash.MAX_DIGEST_SIZE]byte,
	client_aead:   Aead_State,
	server_aead:   Aead_State,

	hash: hash.Algorithm,
	aead: aead.Algorithm,

	// Debugging.
	client_random:        [RANDOM_SIZE]byte,
	unsafe_secret_logger: ^os.File,
	allocator:            runtime.Allocator,

	is_client: bool,
}

init_connection_secrets :: proc(
	secrets:              ^Connection_Secrets,
	handshake_keys:       ^Handshake_Keys,
	running_hash:         ^hash.Context,
	aead_algo:            aead.Algorithm,
	is_client:            bool,
	allocator:            runtime.Allocator,
	client_random:        []byte,
	unsafe_secret_logger: ^os.File = nil,
) {
	LABEL_CLIENT :: []byte{'c', ' ', 'h', 's', ' ', 't', 'r', 'a', 'f', 'f', 'i', 'c'}
	LABEL_SERVER :: []byte{'s', ' ', 'h', 's', ' ', 't', 'r', 'a', 'f', 'f', 'i', 'c'}

	secrets.hash = handshake_keys.hash
	secrets.aead = aead_algo
	secrets.is_client = is_client
	secrets.unsafe_secret_logger = unsafe_secret_logger
	secrets.allocator = allocator

	hash_len := hash.DIGEST_SIZES[secrets.hash]
	transcript_hash_buf: [hash.MAX_DIGEST_SIZE]byte = ---
	transcript_hash := transcript_hash_buf[:hash_len]
	hash.final(running_hash, transcript_hash, true)

	secret_client := secrets.client_secret[:hash_len]
	secret_server := secrets.server_secret[:hash_len]

	err := hkdf_expand_label(
		secrets.hash,
		handshake_keys_secret(handshake_keys),
		LABEL_CLIENT,
		transcript_hash,
		secret_client,
	)
	ensure(err == nil, "tls: HKDF-Expand-Label failed")

	err = hkdf_expand_label(
		secrets.hash,
		handshake_keys_secret(handshake_keys),
		LABEL_SERVER,
		transcript_hash,
		secret_server,
	)
	ensure(err == nil, "tls: HKDF-Expand-Label failed")

	if client_random != nil || unsafe_secret_logger != nil {
		ensure(len(client_random) == RANDOM_SIZE, "tls: invalid client_random")
		ensure(unsafe_secret_logger != nil, "tls: missing unsafe_secret_logger")
		copy(secrets.client_random[:], client_random)

		random_hex := hex.encode(secrets.client_random[:], allocator)
		defer delete(random_hex, allocator)

		client_hex := hex.encode(secret_client, allocator)
		defer delete(client_hex, allocator)

		server_hex := hex.encode(secret_server, allocator)
		defer delete(server_hex, allocator)

		fmt.fprintf(
			secrets.unsafe_secret_logger,
			"CLIENT_HANDSHAKE_TRAFFIC_SECRET %s %s\n",
			random_hex,
			client_hex,
		)
		fmt.fprintf(
			secrets.unsafe_secret_logger,
			"SERVER_HANDSHAKE_TRAFFIC_SECRET %s %s\n",
			random_hex,
			hex.encode(secret_server, context.temp_allocator),
		)
		os.flush(secrets.unsafe_secret_logger)
	}

	update_connection_aead(secrets, true, false)
	update_connection_aead(secrets, false, false)
}

finished_connection_secrets :: proc(
	secrets:        ^Connection_Secrets,
	handshake_keys: ^Handshake_Keys,
	running_hash:   ^hash.Context,
) {
	LABEL_CLIENT :: []byte{'c', ' ', 'a', 'p', ' ', 't', 'r', 'a', 'f', 'f', 'i', 'c'}
	LABEL_SERVER :: []byte{'s', ' ', 'a', 'p', ' ', 't', 'r', 'a', 'f', 'f', 'i', 'c'}

	hash_len := hash.DIGEST_SIZES[secrets.hash]
	zeroes := ZEROES[:hash_len]

	transcript_hash_buf: [hash.MAX_DIGEST_SIZE]byte = ---
	transcript_hash := transcript_hash_buf[:hash_len]
	hash.final(running_hash, transcript_hash)

	// Derive the master secret.
	update_handshake_keys(handshake_keys, zeroes)

	secret_client := secrets.client_secret[:hash_len]
	secret_server := secrets.server_secret[:hash_len]

	err := hkdf_expand_label(
		secrets.hash,
		handshake_keys_secret(handshake_keys),
		LABEL_CLIENT,
		transcript_hash,
		secret_client,
	)
	ensure(err == nil, "tls: HKDF-Expand-Label failed")

	err = hkdf_expand_label(
		secrets.hash,
		handshake_keys_secret(handshake_keys),
		LABEL_SERVER,
		transcript_hash,
		secret_server,
	)
	ensure(err == nil, "tls: HKDF-Expand-Label failed")

	secrets.client_aead.gen = 0
	secrets.server_aead.gen = 0

	update_connection_aead(secrets, true)
	update_connection_aead(secrets, false)
}

can_update_connection_secret :: proc(
	secrets: ^Connection_Secrets,
	is_send: bool,
) -> bool {
	AEAD_MAX_EPOCH := #partial [aead.Algorithm]u64 {
		.AES_GCM_128 = (1 << 48), // 4.7.3
		.AES_GCM_256 = 0,
		.CHACHA20POLY1305 = 0,
	}

	aead_state := is_send == secrets.is_client ? &secrets.client_aead : &secrets.server_aead
	return aead_state.gen + 1 != AEAD_MAX_EPOCH[secrets.aead]
}

should_update_connection_secret :: proc(
	secrets: ^Connection_Secrets,
	is_send: bool,
) -> bool {
	if !can_update_connection_secret(secrets, is_send) {
		return false
	}

	aead_state := is_send == secrets.is_client ? &secrets.client_aead : &secrets.server_aead
	return aead_state.seq >= AEAD_REKEY_SEQ[secrets.aead]
}

update_connection_secret :: proc(
	secrets: ^Connection_Secrets,
	is_send: bool,
) {
	LABEL_UPDATE :: []byte{'t', 'r', 'a', 'f', 'f', 'i', 'c', ' ', 'u', 'p', 'd'}

	hash_len := hash.DIGEST_SIZES[secrets.hash]

	secret: []byte
	switch secrets.is_client {
	case true:
		secret = is_send ? secrets.client_secret[:hash_len] : secrets.server_secret[:hash_len]
	case false:
		secret = is_send ? secrets.server_secret[:hash_len] : secrets.client_secret[:hash_len]
	}

	err := hkdf_expand_label(
		secrets.hash,
		secret,
		LABEL_UPDATE,
		nil,
		secret,
	)
	ensure(err == nil, "tls: HKDF-Expand-Label failed")

	update_connection_aead(secrets, is_send == secrets.is_client)
}

update_connection_aead :: proc(
	secrets:   ^Connection_Secrets,
	is_client: bool,
	debug_log := true,
) {
	tmp: [32]byte
	defer crypto.zero_explicit(&tmp, size_of(tmp))
	key := tmp[:aead.KEY_SIZES[secrets.aead]]

	hash_len := hash.DIGEST_SIZES[secrets.hash]

	aead_state := is_client ? &secrets.client_aead : &secrets.server_aead
	secret := is_client ? secrets.client_secret[:hash_len] : secrets.server_secret[:hash_len]

	err := hkdf_expand_label(
		secrets.hash,
		secret,
		[]byte{'k', 'e', 'y'},
		nil,
		key,
	)
	ensure(err == nil, "tls: HKDF-Expand-Label failed")
	aead.init(&aead_state.ctx, secrets.aead, key)

	err = hkdf_expand_label(
		secrets.hash,
		secret,
		[]byte{'i', 'v',},
		nil,
		aead_state.iv[:],
	)
	ensure(err == nil, "tls: HKDF-Expand-Label failed")

	if secrets.unsafe_secret_logger != nil && debug_log {
		random_hex := hex.encode(secrets.client_random[:], secrets.allocator)
		defer delete(random_hex, secrets.allocator)

		secret_hex := hex.encode(secret, secrets.allocator)
		defer delete(secret_hex, secrets.allocator)

		if is_client {
			fmt.fprintf(
				secrets.unsafe_secret_logger,
				"CLIENT_TRAFFIC_SECRET_%d %s %s\n",
				secrets.client_aead.gen,
				random_hex,
				secret_hex,
			)
		} else {
			fmt.fprintf(
				secrets.unsafe_secret_logger,
				"SERVER_TRAFFIC_SECRET_%d %s %s\n",
				secrets.server_aead.gen,
				random_hex,
				secret_hex,
			)
		}
		os.flush(secrets.unsafe_secret_logger)
	}

	aead_state.seq = 0
	aead_state.gen += 1
}

derive_connection_finished :: proc(secrets: ^Connection_Secrets, transcript_hash: ^hash.Context, dst: []byte, is_client: bool) {
	tmp: [hash.MAX_DIGEST_SIZE]byte
	defer crypto.zero_explicit(&tmp, size_of(tmp))

	hash_len := hash.DIGEST_SIZES[secrets.hash]

	key := tmp[:hash_len]
	secret := is_client ? secrets.client_secret[:hash_len] : secrets.server_secret[:hash_len]

	err := hkdf_expand_label(
		secrets.hash,
		secret,
		[]byte{'f', 'i', 'n', 'i', 's', 'h', 'e', 'd'},
		nil,
		key,
	)
	ensure(err == nil, "tls: HKDF-Expand-Label failed")

	hash.final(transcript_hash, dst, true)
	hmac.sum(secrets.hash, dst, dst, key)
}

@(require_results)
verify_connection_finished :: proc(secrets: ^Connection_Secrets, transcript_hash: ^hash.Context, verify_data: []byte, is_client: bool) -> bool {
	tmp: [hash.MAX_DIGEST_SIZE]byte

	hash_len := hash.DIGEST_SIZES[secrets.hash]
	derived := tmp[:hash_len]

	derive_connection_finished(secrets, transcript_hash, derived, !is_client)

	return crypto.compare_constant_time(derived, verify_data) == 1
}

clear_connection_secrets :: proc(secrets: ^Connection_Secrets) {
	crypto.zero_explicit(&secrets.client_secret, size_of(secrets.client_secret))
	crypto.zero_explicit(&secrets.server_secret, size_of(secrets.server_secret))
	aead.reset(&secrets.client_aead.ctx)
	aead.reset(&secrets.server_aead.ctx)

	if secrets.unsafe_secret_logger != nil {
		os.close(secrets.unsafe_secret_logger)
		secrets.unsafe_secret_logger = nil
	}
}
