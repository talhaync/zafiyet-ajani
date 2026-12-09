# Weak cryptography, weak randomness and disabled certificate checks

FAMILY: Cryptographic weaknesses
LANGUAGES: Python, Java, JavaScript (Node.js), PHP, C, C#, Go
SEVERITY: Medium to high (cracked passwords, guessable tokens, readable or forged data)

## Members (pick the most specific one that fits)
- CWE-916: Use of Password Hash With Insufficient Computational Effort
  Passwords are hashed with a FAST hash (MD5, SHA-1, SHA-256, even with salt) instead of a
  slow password hash (bcrypt, scrypt, argon2, PBKDF2 with many iterations).
- CWE-328: Use of Weak Hash
  MD5 or SHA-1 is used where security depends on the hash: signatures, integrity checks
  of downloads, tokens, HMAC with MD5.
- CWE-327: Use of a Broken or Risky Cryptographic Algorithm
  Broken ciphers or modes: DES, 3DES, RC4, Blowfish, AES in ECB mode, custom XOR "encryption".
- CWE-326: Inadequate Encryption Strength
  Keys too short: RSA below 2048 bits, AES-64-style homemade keys, 512-bit DH.
- CWE-338: Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)
  A normal random generator makes security values (session IDs, reset tokens, passwords,
  OTP codes, keys): Python random, JavaScript Math.random(), Java java.util.Random,
  C rand(), PHP rand()/mt_rand().
- CWE-330: Use of Insufficiently Random Values
  General: predictable seeds (srand(time(NULL)), random.seed(1234)), tokens built from
  time, user ID or a counter.
- CWE-295: Improper Certificate Validation
  TLS certificate checks are turned off: requests verify=False, rejectUnauthorized: false,
  a TrustManager that accepts everything, CURLOPT_SSL_VERIFYPEER = 0, ssl._create_unverified_context().
- CWE-347: Improper Verification of Cryptographic Signature
  A signature (JWT, update package, webhook) is not checked or is checked incorrectly.

## Look for
- hashlib.md5 / hashlib.sha1 / sha256 / MessageDigest.getInstance("MD5") / md5() / sha1()
  applied to a variable named password, pwd, passwd or pin.
- Cipher.getInstance("DES/..."), "AES/ECB/...", or just "AES" in Java (defaults to ECB),
  DES.new / ARC4.new (PyCryptodome), crypto.createCipheriv("des-...", ...), mcrypt.
- KeyPairGenerator.initialize(1024), rsa.generate_private_key(key_size=1024).
- random.random/randint/choice/choices/getrandbits, Math.random(), new Random(),
  rand(), mt_rand(), uniqid() used to build tokens, passwords, codes or IDs.
- verify=False, rejectUnauthorized: false, NODE_TLS_REJECT_UNAUTHORIZED=0,
  checkServerTrusted() with an empty body, HostnameVerifier returning true.

## Not a vulnerability when
- MD5/SHA-1 is used for non-security purposes: cache keys, file deduplication,
  checksums against accidental corruption, ETags.
- Normal random is used for games, shuffling, sampling, test data, retry jitter.
- Secure alternatives are used: secrets.token_urlsafe(), os.urandom(), crypto.randomBytes(),
  crypto.randomUUID(), SecureRandom, random_bytes(), bcrypt/argon2/scrypt,
  hashlib.pbkdf2_hmac with a random salt and a high iteration count, AES-GCM, RSA 2048+.
- verify=False appears only in test code that talks to a local test server.

## Choosing the right CWE
1. Password hashed with a fast hash? -> CWE-916 (CWE-328 also acceptable for MD5/SHA-1)
2. MD5/SHA-1 for signatures or integrity? -> CWE-328
3. Broken cipher or ECB mode? -> CWE-327
4. Key too short? -> CWE-326
5. Normal PRNG for security values? -> CWE-338 (predictable seed/time-based token: CWE-330)
6. Certificate validation disabled? -> CWE-295
7. Signature not verified? -> CWE-347

## Vulnerable example (Python): password hashing
```python
def save_user(db, name, password):
    digest = hashlib.sha1(password.encode()).hexdigest()
    db.execute("INSERT INTO users (name, pw) VALUES (?, ?)", (name, digest))
```

## Fixed example (Python)
```python
def save_user(db, name, password):
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
    db.execute("INSERT INTO users (name, salt, pw) VALUES (?, ?, ?)", (name, salt, digest))
```

## Vulnerable example (JavaScript): reset token
```javascript
const resetToken = Math.random().toString(36).slice(2);
```
Fix: const resetToken = crypto.randomBytes(32).toString("hex");

## Vulnerable example (Java): ECB mode
```java
Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
c.init(Cipher.ENCRYPT_MODE, key);
```

## Vulnerable example (C): predictable session ID
```c
srand(time(NULL));
snprintf(session_id, sizeof(session_id), "%08x", rand());
```

## Vulnerable example (Python): certificate check disabled
```python
resp = requests.post("https://payments.example.com/charge", json=order, verify=False)
```

## How to report
- LINE: the line that calls the weak hash, cipher, key size, random function or
  disables verification.
- CWE: CWE-916, CWE-328, CWE-327, CWE-326, CWE-338, CWE-330, CWE-295 or CWE-347 as above.
- FIX: use bcrypt/argon2/scrypt/PBKDF2 for passwords, SHA-256+ or HMAC for integrity,
  AES-GCM, RSA 2048+, a cryptographic random generator, and keep certificate checks on.
