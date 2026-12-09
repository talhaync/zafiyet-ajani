# CWE-502: Deserialization of Untrusted Data

FAMILY: Insecure deserialization
ALSO CALLED: Insecure Deserialization, Unpickling, PHP Object Injection
LANGUAGES: Java, Python, PHP, JavaScript (Node.js), C#
SEVERITY: Critical (often remote code execution)

## Summary
Deserialization turns bytes back into objects. Some formats (Java serialization,
Python pickle, PHP serialize, YAML with full types) can create ANY class and run code
while the object is being built. If an attacker controls the bytes, they control
which code runs. Plain data formats such as JSON do not have this problem.

## Look for
- Java: ObjectInputStream.readObject() / readUnshared(), XMLDecoder.readObject(),
  XStream.fromXML() without a type allow-list, Jackson with enableDefaultTyping()
  or @JsonTypeInfo(use = Id.CLASS), SnakeYAML new Yaml().load() (older versions).
- Python: pickle.load/loads, cPickle, dill, shelve, marshal.loads, jsonpickle.decode,
  yaml.load(data, Loader=yaml.Loader) or yaml.unsafe_load, joblib.load on uploaded files.
- PHP: unserialize() on cookies, POST data or files (magic methods __wakeup,
  __destruct, __toString run); in PHP 7 and older also phar:// paths in file functions.
- Node.js: require("node-serialize").unserialize(), funcster, serialize-to-js.
- C#: BinaryFormatter.Deserialize, Json.NET with TypeNameHandling.All or Auto.
- Typical untrusted sources: cookies, hidden form fields, request bodies, message
  queues, cache entries written by clients, uploaded files, network sockets.

## Not a vulnerability when
- A plain data format is used: json.loads, JSON.parse, json_decode, or Jackson reading
  into one fixed class (mapper.readValue(json, Cart.class)) without default typing.
- yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader) is used.
- PHP unserialize($data, ['allowed_classes' => false]) is used (still prefer JSON).
- Java uses an ObjectInputFilter that allows only a short list of expected classes.
- The data comes only from a trusted place the attacker cannot write to (for example
  a file the program created itself), or it is signed with a secret key (HMAC) and
  the signature is checked BEFORE deserializing.

## Do not confuse with
- CWE-915 (mass assignment): input sets fields of an object, no deserialization of classes.
- CWE-94 (code injection): input is evaluated as source code with eval().
- CWE-20 (Improper Input Validation): too general; report CWE-502 when untrusted bytes reach a deserializer.

## Vulnerable example (Java servlet): object stored in a cookie
```java
String raw = getCookie(request, "cart");
byte[] bytes = Base64.getDecoder().decode(raw);
ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes));
Cart cart = (Cart) in.readObject();     // any class on the classpath can be created
```

## Fixed example (Java): plain JSON into one fixed class
```java
String raw = getCookie(request, "cart");
Cart cart = new ObjectMapper().readValue(Base64.getDecoder().decode(raw), Cart.class);
```

## Vulnerable example (Python): session data in a cookie
```python
prefs = pickle.loads(base64.b64decode(request.cookies["prefs"]))
```
Fix: prefs = json.loads(base64.b64decode(request.cookies["prefs"]))

## Vulnerable example (PHP)
```php
$cart = unserialize(base64_decode($_COOKIE['cart']));
```
Fix: $cart = json_decode(base64_decode($_COOKIE['cart']), true);

## Vulnerable example (Node.js)
```javascript
const serialize = require("node-serialize");
const profile = serialize.unserialize(Buffer.from(req.cookies.profile, "base64").toString());
```

## How to report
- LINE: the line that calls the deserializer (readObject, pickle.loads, unserialize, ...)
  on the untrusted data.
- CWE: CWE-502 Deserialization of Untrusted Data
- FIX: use a plain data format (JSON) for untrusted data; if native serialization is
  unavoidable, allow-list the expected classes or sign the data and check the signature first.
