# NCCoE SP 1800-38B lab data, rebuilt

The source code for tests C.7 and C.8 of NCCoE SP 1800-38B (preliminary draft, Appendix C): RSA encryption
and decryption and ECDSA signing and verification, written with the Java classes the test names
(`KeyPairGenerator`, `KeyFactory`, `Signature`, `SignatureException`) and `Cipher`. It compiles with
`javac` (the test does that when a JDK is present). `tests/test_nccoe_lab.py` says which lines must be
found. The keystores for C.3 and C.4 and the traffic for C.1 and C.2 are made at test time, never committed.
