# REALITY fallback via the HTTP listener

Regression test for E-08. Patch 1600 already resets inherited deadlines.
Exercise the actual lazy TLS listener with net/http setting ReadHeaderTimeout.
A second request must reach the local TLS target after the header deadline
and the fallback idle timer must still close the connection.
