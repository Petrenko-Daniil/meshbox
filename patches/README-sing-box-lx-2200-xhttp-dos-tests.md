# sing-box-lx-2200-xhttp-dos-tests.patch

Test-only. Fixes two `TestServerDoSHardening` cases added by patch 1200 that
failed against correct server behaviour: the "rejected body" was larger than
`sc_max_each_post_bytes` (413 before the session limit), and the capture
handler returned at once, which ends the pre-handshake state.
