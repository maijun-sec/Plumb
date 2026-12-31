# 逐规则

由 `build_report.py` 生成。口径：**在飞 XSS 标签**（与提交状态口径只差 `dfa-taint-xss-injection` 一行，该行两个口径都列出）。

| 规则 | TP | FP | precision | 基线 TP | 基线 FP | ΔTP | ΔFP |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `dfa-boundary-integer-overflow` | 4 417 | 2 549 | 0.634 | 4 423 | 2 756 | -6 | -207 |
| `dfa-taint-integer-overflow` | 3 604 | 1 361 | 0.726 | 3 597 | 1 733 | +7 | -372 |
| `dfa-boundary-integer-underflow` | 3 335 | 972 | 0.774 | 3 335 | 1 181 | +0 | -209 |
| `dfa-boundary-array-out-of-bounds` | 2 614 | 1 336 | 0.662 | 1 604 | 548 | +1010 | +788 |
| `dfa-boundary-divide-by-zero` | 1 850 | 1 726 | 0.517 | 1 850 | 1 774 | +0 | -48 |
| `ast-style-info-exposure-querystring` | 2 220 | 1 200 | 0.649 | 2 465 | 6 505 | -245 | -5305 |
| `dfa-taint-integer-underflow` | 2 084 | 604 | 0.775 | 2 084 | 604 | +0 | +0 |
| `dfa-taint-sql-injection` | 2 220 | 195 | 0.919 | 2 160 | 397 | +60 | -202 |
| `dfa-taint-unchecked-array-index` | 1 936 | 180 | 0.915 | 1 909 | 375 | +27 | -195 |
| `dfa-taint-path-traversal` | 1 776 | 180 | 0.908 | 1 728 | 180 | +48 | +0 |
| `dfa-taint-http-response-splitting` | 1 776 | 156 | 0.919 | 1 728 | 311 | +48 | -155 |
| `dfa-taint-uncontrolled-mem-alloc` | 1 506 | 192 | 0.887 | 1 467 | 204 | +39 | -12 |
| `dfa-taint-resource-exhaustion` | 1 401 | 121 | 0.920 | 1 373 | 291 | +28 | -170 |
| `dfa-taint-xss-injection` | 1 332 | 144 | 0.902 | 1 296 | 144 | +36 | +0 |
| `dfa-taint-numeric-truncation` | 1 146 | 96 | 0.923 | 1 116 | 96 | +30 | +0 |
| `dfa-taint-unchecked-loop-condition` | 432 | 612 | 0.414 | 432 | 612 | +0 | +0 |
| `ast-style-icast-int-mult-long` | 228 | 624 | 0.268 | 228 | 624 | +0 | +0 |
| `dfa-taint-format-string` | 666 | 54 | 0.925 | 648 | 111 | +18 | -57 |
| `ast-security-cleartext-socket-usage` | 237 | 306 | 0.436 | 110 | 153 | +127 | +153 |
| `dfa-taint-command-injection` | 444 | 45 | 0.908 | 432 | 45 | +12 | +0 |
| `dfa-taint-external-config-setting` | 444 | 45 | 0.908 | 432 | 45 | +12 | +0 |
| `dfa-taint-ldap-injection` | 444 | 45 | 0.908 | 432 | 45 | +12 | +0 |
| `dfa-taint-unsafe-reflection` | 444 | 45 | 0.908 | 432 | 45 | +12 | +0 |
| `dfa-taint-cookie-injection` | 444 | 39 | 0.919 | 432 | 80 | +12 | -41 |
| `dfa-taint-xpath-injection` | 444 | 39 | 0.919 | 432 | 71 | +12 | -32 |
| `ast-security-unused-variable-assignment` | 248 | 200 | 0.554 | 248 | 200 | +0 | +0 |
| `ast-security-null-deref-from-return-ast` | 264 | 148 | 0.641 | 203 | 134 | +61 | +14 |
| `ast-bug-equals-avoid-null` | 73 | 305 | 0.193 | 73 | 305 | +0 | +0 |
| `dfa-taint-open-redirect` | 333 | 36 | 0.902 | 324 | 36 | +9 | +0 |
| `dfa-taint-null-dereference` | 143 | 225 | 0.389 | 143 | 225 | +0 | +0 |
| `dfa-taint-null-deref-from-return` | 151 | 201 | 0.429 | 151 | 201 | +0 | +0 |
| `ast-style-unused-assignment` | 180 | 112 | 0.616 | 278 | 840 | -98 | -728 |
| `ast-security-unbounded-mem-alloc` | 103 | 171 | 0.376 | 103 | 171 | +0 | +0 |
| `ast-security-insecure-communication` | 111 | 159 | 0.411 | 111 | 159 | +0 | +0 |
| `ast-security-hardcoded-password-sink-ast` | 111 | 156 | 0.416 | 111 | 156 | +0 | +0 |
| `ast-style-string-eq-operator` | 91 | 128 | 0.416 | 91 | 128 | +0 | +0 |
| `ast-style-null-deref-from-return` | 97 | 68 | 0.588 | 97 | 68 | +0 | +0 |
| `dfa-style-numeric-conversion` | 54 | 93 | 0.367 | 54 | 93 | +0 | +0 |
| `ast-style-absent-codeblock-in-case` | 39 | 97 | 0.287 | 39 | 97 | +0 | +0 |
| `dfa-taint-cleartext-network-credential-sink` | 108 | 9 | 0.923 | 108 | 25 | +0 | -16 |
| `ast-style-weak-crypto` | 102 | 0 | 1.000 | 102 | 0 | +0 | +0 |
| `dfa-taint-cleartext-tx` | 38 | 56 | 0.404 | 37 | 63 | +1 | -7 |
| `ast-style-empty-statement-block` | 85 | 0 | 1.000 | 85 | 0 | +0 | +0 |
| `ast-style-poor-code-quality` | 85 | 0 | 1.000 | 85 | 0 | +0 | +0 |
| `ast-style-suspicious-comment` | 85 | 0 | 1.000 | 85 | 0 | +0 | +0 |
| `ast-security-insecure-crypto` | 68 | 0 | 1.000 | 68 | 0 | +0 | +0 |
| `ast-security-obsolete-api` | 68 | 0 | 1.000 | 68 | 0 | +0 | +0 |
| `dfa-value-weak-cipher` | 68 | 0 | 1.000 | 68 | 0 | +0 | +0 |
| `dfa-taint-credential-exposure` | 36 | 31 | 0.537 | 36 | 30 | +0 | +1 |
| `dfa-taint-plaintext-password-sink` | 36 | 31 | 0.537 | 36 | 30 | +0 | +1 |
| `ast-style-compare-instead-of-assigning` | 35 | 31 | 0.530 | 35 | 31 | +0 | +0 |
| `ast-style-thread-in-servlet` | 64 | 0 | 1.000 | 64 | 0 | +0 | +0 |
| `ast-security-plaintext-cookie` | 36 | 19 | 0.655 | 36 | 19 | +0 | +0 |
| `dfa-controlflow-off-by-one` | 54 | 0 | 1.000 | 54 | 0 | +0 | +0 |
| `ast-security-weak-hash` | 51 | 0 | 1.000 | 51 | 0 | +0 | +0 |
| `dfa-security-runtime-exec` | 51 | 0 | 1.000 | 51 | 0 | +0 | +0 |
| `dfa-style-off-by-one-loop` | 51 | 0 | 1.000 | 51 | 0 | +0 | +0 |
| `dfa-value-weak-hash` | 51 | 0 | 1.000 | 51 | 0 | +0 | +0 |
| `ast-security-hardcoded-crypto-key` | 18 | 31 | 0.367 | 18 | 31 | +0 | +0 |
| `ast-style-incomplete-cleanup` | 18 | 31 | 0.367 | 18 | 31 | +0 | +0 |
| `ast-style-uncleared-sensitive-info` | 18 | 31 | 0.367 | 18 | 31 | +0 | +0 |
| `dfa-security-insecure-temp-file` | 18 | 31 | 0.367 | 18 | 31 | +0 | +0 |
| `ast-error-error-message-info-leak` | 34 | 0 | 1.000 | 34 | 0 | +0 | +0 |
| `ast-quality-env-var` | 34 | 0 | 1.000 | 34 | 0 | +0 | +0 |
| `ast-security-always-false-assertion` | 34 | 0 | 1.000 | 0 | 0 | +34 | +0 |
| `ast-security-weak-prng` | 34 | 0 | 1.000 | 34 | 0 | +0 | +0 |
| `ast-style-avoid-print-stack-trace` | 34 | 0 | 1.000 | 34 | 0 | +0 | +0 |
| `ast-style-env-var-info-exposure` | 34 | 0 | 1.000 | 34 | 0 | +0 | +0 |
| `ast-style-log-info-leak` | 34 | 0 | 1.000 | 34 | 0 | +0 | +0 |
| `ast-style-overly-broad-catch` | 34 | 0 | 1.000 | 34 | 0 | +0 | +0 |
| `ast-style-system-exit-usage` | 34 | 0 | 1.000 | 34 | 0 | +0 | +0 |
| `dfa-controlflow-embedded-payload-exec` | 34 | 0 | 1.000 | 0 | 0 | +34 | +0 |
| `dfa-controlflow-peer-identity-gate` | 34 | 0 | 1.000 | 0 | 0 | +34 | +0 |
| `ast-style-multiple-binds-same-port` | 18 | 2 | 0.900 | 18 | 2 | +0 | +0 |
| `ast-style-random-iv-cbc` | 18 | 0 | 1.000 | 18 | 0 | +0 | +0 |
| `dfa-style-incorrect-block-delimitation` | 18 | 0 | 1.000 | 18 | 0 | +0 | +0 |
| `ast-bug-incorrect-return-comparison` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-error-catch-log` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-error-catch-of-throwable` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-error-catch-throwable` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-error-explicit-finalize` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-security-compare-classes-by-name` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-security-insecure-cookie` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-security-process-control` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-security-unchecked-return` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-assignment-in-condition` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-call-to-thread-run` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-catch-nullpointer-exception` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-explicit-finalize` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-form-get-password` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-info-exposure-in-comment` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-insufficient-session-expiration` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-literal-boolean-condition` | 16 | 1 | 0.941 | 16 | 1 | +0 | +0 |
| `ast-style-missing-break` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-missing-crypto-step` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-missing-password-masking` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-no-effect-statement` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-predictable-salt` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-print-stack-trace` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-redirect-without-exit` | 16 | 1 | 0.941 | 16 | 1 | +0 | +0 |
| `ast-style-return-from-finally` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-return-in-finally` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-seeded-random` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-unprotected-cred-transport` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `ast-style-unsalted-one-way-hash` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `dfa-controlflow-file-timestamp-restore` | 17 | 0 | 1.000 | 0 | 0 | +17 | +0 |
| `dfa-security-insecure-cookie` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `dfa-security-persistent-cookie` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `dfa-security-shell-error-exposure` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `dfa-style-empty-error-block` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `dfa-style-missing-default-case` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `dfa-style-self-assign` | 17 | 0 | 1.000 | 17 | 0 | +0 | +0 |
| `dfa-controlflow-hardcoded-mail-send` | 16 | 0 | 1.000 | 0 | 0 | +16 | +0 |
| `dfa-controlflow-screen-capture-to-disk` | 16 | 0 | 1.000 | 0 | 0 | +16 | +0 |
| `ast-quality-always-true` | 15 | 0 | 1.000 | 15 | 0 | +0 | +0 |
| `ast-security-env-var-info-exposure-ast` | 12 | 0 | 1.000 | 12 | 0 | +0 | +0 |
| `dfa-taint-divide-by-zero` | 9 | 0 | 1.000 | 9 | 4 | +0 | -4 |
| `ast-style-infinite-loop` | 6 | 0 | 1.000 | 6 | 0 | +0 | +0 |
| `ast-security-mutable-static-field` | 5 | 0 | 1.000 | 5 | 0 | +0 | +0 |
| `ast-security-unclosed-resource` | 5 | 0 | 1.000 | 5 | 0 | +0 | +0 |
| `dfa-taint-assignment-in-conditional` | 1 | 2 | 0.333 | 1 | 2 | +0 | +0 |
| `dfa-taint-leak` | 3 | 0 | 1.000 | 3 | 0 | +0 | +0 |
| `ast-error-super-finalize` | 2 | 0 | 1.000 | 2 | 0 | +0 | +0 |
| `ast-error-throw-generic-exception` | 2 | 0 | 1.000 | 2 | 0 | +0 | +0 |
| `ast-quality-always-false` | 2 | 0 | 1.000 | 2 | 0 | +0 | +0 |
| `ast-style-class-based-issue-491` | 1 | 0 | 1.000 | 1 | 0 | +0 | +0 |
| `ast-style-conditional-constant` | 1 | 0 | 1.000 | 1 | 0 | +0 | +0 |
| `ast-style-cwe580-clone-without-super` | 1 | 0 | 1.000 | 1 | 0 | +0 | +0 |
| `ast-style-cwe600-uncaught-exception` | 1 | 0 | 1.000 | 1 | 0 | +0 | +0 |
| `ast-style-non-serializable-in-session` | 1 | 0 | 1.000 | 1 | 0 | +0 | +0 |
| `ast-style-object-hijack` | 1 | 0 | 1.000 | 1 | 0 | +0 | +0 |
| `dfa-controlflow-uncaught-throw` | 0 | 1 | 0.000 | 0 | 1 | +0 | +0 |

## `dfa-taint-xss-injection` 在两个口径下

| 口径 | TP | FP | precision |
| --- | --- | --- | --- |
| 提交状态（只认 CWE-79） | 0 | 0 | 0.000 |
| 在飞标签（认 CWE-79/80/81/83） | 1 332 | 144 | 0.902 |
