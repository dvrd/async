# QIFS interop corpus (excerpt)

These files come unchanged from the QIFS repository,
<https://github.com/qpackers/qifs>, at commit
`da52cd936b3e34dac7ac12aa8066fc57676af106`, under the MIT licence in
`LICENSE.md` (Copyright 2019 Dmitri Tikhonov et al.).

- `netbsd.qif` is `qifs/netbsd.qif`: the header lists, one `name<TAB>value`
  line per field and a blank line between lists.
- `<encoder>.netbsd.out.<table>.<blocked>.<ack>` is
  `encoded/qpack-05/<encoder>/netbsd.out.<table>.<blocked>.<ack>`: that
  encoder's output for the lists in the QPACK offline interop framing (a
  64-bit stream ID, a 32-bit length and that many octets per record; stream 0
  is the encoder stream, stream n the field section of the nth list), for a
  decoder with a dynamic table of `<table>` octets and `<blocked>` blocked
  streams, `<ack>` 1 when the encoder assumed each section acknowledged at
  once.

`qpack_decodes_the_qifs_corpus` in `tests/unit/http/v3/qpack_test.odin`
decodes each output and compares it with the lists. To refresh the excerpt,
download the same paths at a newer commit and update the commit above.
