#pragma once
// Self-signed test certificates (P-256, valid until 2126), made with:
//   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 36500 -nodes \
//     -subj /CN=localhost -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
// kOtherCert: the same with -subj /CN=other and no SAN (a certificate for
// another name / an unrelated CA).
namespace testcerts {

inline constexpr const char* kLocalhostCert = R"(-----BEGIN CERTIFICATE-----
MIIBmjCCAUGgAwIBAgIUF4gknaUIX3IeUU9SddQhtDR0YBwwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MDkyNTIxMTY0MloYDzIxMjYwOTAx
MjExNjQyWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAASS0feXZL0pdW7Uwof/i8AOVUFpCljUPLyguPsq975UqdqEoHu042QH
/Q8ueFowOq8ey88BP+0uFS14i0LOfeRfo28wbTAdBgNVHQ4EFgQU30iSDztU6feE
zckcXbFNuRYgbiQwHwYDVR0jBBgwFoAU30iSDztU6feEzckcXbFNuRYgbiQwDwYD
VR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwCgYIKoZI
zj0EAwIDRwAwRAIgf1u18cM4GjtFk7A+fCC/1P7f5Ski43TODA7JDgUWOhYCIHh4
qGxfu918IIRDn/k6+3ETi5VIId81JdebJOF1Bczl
-----END CERTIFICATE-----
)";
inline constexpr const char* kLocalhostKey = R"(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgadC3CZWIjkhzRAsy
QW9/ythixwIXVm2atcSwt8hm4PChRANCAASS0feXZL0pdW7Uwof/i8AOVUFpCljU
PLyguPsq975UqdqEoHu042QH/Q8ueFowOq8ey88BP+0uFS14i0LOfeRf
-----END PRIVATE KEY-----
)";
inline constexpr const char* kOtherCert = R"(-----BEGIN CERTIFICATE-----
MIIBdzCCAR2gAwIBAgIUaMjJM7j7ZoC80J964LhUS33TSjowCgYIKoZIzj0EAwIw
EDEOMAwGA1UEAwwFb3RoZXIwIBcNMjYwOTI1MjExNjQyWhgPMjEyNjA5MDEyMTE2
NDJaMBAxDjAMBgNVBAMMBW90aGVyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
66EZ0PBQyOT3veD7ZrJMT74q6swZblB00IUBgxzXNEPZzoQk6zPZWeyCpbWcuCde
A8NNJfUaXeUFZwsBiprVlKNTMFEwHQYDVR0OBBYEFCi2C6V+cmmbo5ehP9VUUzdh
xB65MB8GA1UdIwQYMBaAFCi2C6V+cmmbo5ehP9VUUzdhxB65MA8GA1UdEwEB/wQF
MAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhALk5LAHTO8EmA3JUojCprsgZGnBMWnIF
CASCpgy5UPu3AiATB4+g1XhE21tNAunsbqtA5bcFrpHeOmEKeCuqavyr3w==
-----END CERTIFICATE-----
)";
inline constexpr const char* kOtherKey = R"(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgb48fHXEnfAAehNtU
5TaWOZYP8pwkytbHL9lZ209Dr3ehRANCAATroRnQ8FDI5Pe94PtmskxPvirqzBlu
UHTQhQGDHNc0Q9nOhCTrM9lZ7IKltZy4J14Dw00l9Rpd5QVnCwGKmtWU
-----END PRIVATE KEY-----
)";

}  // namespace testcerts
