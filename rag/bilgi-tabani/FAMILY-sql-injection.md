# CWE-89: Improper Neutralization of Special Elements used in an SQL Command

FAMILY: SQL injection
ALSO CALLED: SQL Injection, SQLi
LANGUAGES: All languages that talk to a database (Python, PHP, Java, JavaScript, C#, C)
SEVERITY: Critical (reading or changing any data, login bypass, sometimes command execution)

## Summary
SQL injection happens when input is pasted into the TEXT of an SQL query, so that
characters like ' or -- in the input change the structure of the query.

## Look for
- An SQL query (SELECT, INSERT, UPDATE, DELETE, WHERE, ORDER BY) built from strings
  together with a variable:
  - concatenation: "... WHERE id = " + id, "..." . $id (PHP)
  - formatting: f"... {x}", "...%s" % x, "...{}".format(x), String.format(...)
  - template literals: `... ${x}` (JavaScript)
  - variables inside double quotes in PHP: "... WHERE name = '$name'"
- The query is often built on one line and executed on a later line:
  query = "..." + x  then  cursor.execute(query)
- Dangerous execution APIs when given a built string: execute(), executeQuery(),
  createStatement(), mysqli_query(), ->query(), connection.query(), raw(), Sequelize.query().
- ORDER BY, column or table names taken from input. These cannot be parameterized,
  so they need an allow-list.

## Not a vulnerability when
- Parameterized queries / prepared statements are used and the input is passed
  separately: cursor.execute("... WHERE id = ?", (uid,)), PreparedStatement with ?,
  $stmt->bind_param(...), connection.query("... WHERE id = ?", [id]).
- The variable is converted to a number first and cannot contain text
  (int(x), Integer.parseInt(x), (int)$x), or comes from an allow-list.
- An ORM is used with normal filters (Model.objects.filter(name=x)), not raw SQL.
- Note: a value that is only "validated" with a weak check (length, a few blocked
  words) is still vulnerable if it is concatenated into the query.

## NoSQL databases (MongoDB, Mongoose, CouchDB)
- CWE-943: Improper Neutralization of Special Elements in Data Query Logic
  The query is an object, not text. If a request value is put into the query object
  unchanged ({ username: req.body.username }), the client can send an object
  such as {"$ne": null} or {"$gt": ""} instead of a string and match every record.
  $where / mapReduce with strings built from input is code injection inside the database.
- Look for: find / findOne / update / deleteMany / count with a query object that holds
  req.body / req.query / req.params values directly; "$where": "this.x == '" + input + "'".
- Not a vulnerability when: the value is converted to the expected type first
  (String(id), Number(id), new ObjectId(id)), checked with typeof, or the schema
  sanitizes it (mongo-sanitize, express-mongo-sanitize, strict schema casting).

## Do not confuse with
- CWE-20 (Improper Input Validation): too general. If input reaches the SQL text, report CWE-89.
- CWE-943 (Improper Neutralization of Special Elements in Data Query Logic): use it for
  NoSQL query objects; use CWE-89 when SQL text is built.
- CWE-78 (OS command) or CWE-94 (code injection): those are about shell commands
  and program code, not SQL.

## Vulnerable example (Java): login check with string concatenation
```java
String sql = "SELECT id FROM users WHERE email = '" + email +
             "' AND pass_hash = '" + hash + "'";
ResultSet rs = conn.createStatement().executeQuery(sql);
```

## Fixed example (Java)
```java
PreparedStatement ps = conn.prepareStatement(
    "SELECT id FROM users WHERE email = ? AND pass_hash = ?");
ps.setString(1, email);
ps.setString(2, hash);
ResultSet rs = ps.executeQuery();
```

## Vulnerable example (PHP): variable inside the query string
```php
$cat = $_POST['category'];
$result = mysqli_query($db, "SELECT name, price FROM products WHERE category = '$cat'");
```

## Vulnerable example (JavaScript, Node.js)
```javascript
const rows = await db.query(`SELECT * FROM orders WHERE status = '${req.body.status}'`);
```

## Vulnerable example (Python): sort column from input
```python
def list_products(conn, sort_by):
    return conn.execute(f"SELECT name, price FROM products ORDER BY {sort_by}").fetchall()
```

## Fixed example (Python): allow-list for identifiers
```python
ALLOWED_SORT = {"name", "price"}

def list_products(conn, sort_by):
    if sort_by not in ALLOWED_SORT:
        sort_by = "name"
    return conn.execute(f"SELECT name, price FROM products ORDER BY {sort_by}").fetchall()
```

## Vulnerable example (JavaScript, MongoDB): login with the request values in the query
```javascript
app.post('/login', async (req, res) => {
  const user = await User.findOne({ username: req.body.username, password: req.body.password })
  if (!user) return res.status(401).send('Invalid login')
  res.json({ token: createToken(user) })
})
```
Sending {"username": "admin", "password": {"$ne": ""}} logs in as admin (CWE-943).
Fix: String(req.body.username), look the user up by name only and compare a password hash.

## How to report
- LINE: the line where the query text is built with the input (if it is built and
  executed on different lines, report the building line and mention the execution line).
- CWE: CWE-89 Improper Neutralization of Special Elements used in an SQL Command (SQL Injection);
  for NoSQL query objects CWE-943.
- FIX: use a parameterized query / prepared statement; use an allow-list for
  column and table names.
