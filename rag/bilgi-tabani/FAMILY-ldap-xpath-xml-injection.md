# LDAP, XPath and XML injection

FAMILY: Query and markup injection (non-SQL)
LANGUAGES: Java, C#, PHP, Python
SEVERITY: Medium to high (login bypass, reading other users' data, corrupting documents)

## Members (pick the most specific one that fits)
- CWE-90: Improper Neutralization of Special Elements used in an LDAP Query
  Also called LDAP injection. Input is concatenated into an LDAP search filter, so
  characters like * ( ) | & change the filter.
- CWE-643: Improper Neutralization of Data within XPath Expressions
  Also called XPath injection. Input is concatenated into an XPath expression, so
  ' or "or 1=1" change which XML nodes are selected.
- CWE-91: XML Injection
  Input is placed into an XML document as raw text, so < > and quotes add new
  elements or attributes.

## Look for
- LDAP: DirContext.search(base, filter, ...) or ldap_search() where the filter string
  is built like "(uid=" + user + ")" or "(&(cn=" . $name . ")...)".
- XPath: xpath.evaluate(expr, ...), xpath.compile(expr), $xml->xpath($expr),
  lxml tree.xpath(expr) where expr is built with + , . , f-strings or format().
- XML: XML text built by string concatenation with input
  ("<user><name>" + name + "</name></user>") and then parsed, stored or sent.

## Not a vulnerability when
- LDAP: input is escaped for filters (for example the Spring LDAP / OWASP encoder
  LDAP filter encoding, or ldap_escape($x, "", LDAP_ESCAPE_FILTER) in PHP).
- XPath: parameterized XPath is used (XPathVariableResolver in Java, lxml
  tree.xpath("//user[@name=$n]", n=name) in Python).
- XML: the document is built with a DOM/XML library (createElement / setTextContent,
  ElementTree.SubElement) which escapes text automatically.

## Vulnerable example (Java, LDAP)
```java
String filter = "(&(uid=" + username + ")(userPassword=" + password + "))";
NamingEnumeration<SearchResult> r = ctx.search("ou=people,dc=corp", filter, controls);
```
A username of `*)(uid=*))(|(uid=*` turns the filter into one that matches everyone.

## Vulnerable example (Java, XPath)
```java
String expr = "//account[name/text()='" + name + "' and pin/text()='" + pin + "']";
Node match = (Node) xpath.evaluate(expr, doc, XPathConstants.NODE);
```

## Vulnerable example (Python, XML)
```python
def order_xml(item, qty):
    return "<order><item>" + item + "</item><qty>" + qty + "</qty></order>"
```

## Fixed example (Python, XML)
```python
import xml.etree.ElementTree as ET

def order_xml(item, qty):
    order = ET.Element("order")
    ET.SubElement(order, "item").text = item
    ET.SubElement(order, "qty").text = str(int(qty))
    return ET.tostring(order, encoding="unicode")
```

## How to report
- LINE: the line where the filter, expression or XML text is built with the input.
- CWE: CWE-90 (LDAP), CWE-643 (XPath) or CWE-91 (XML).
- FIX: escape input for the specific language, use parameterized XPath, build XML
  with a library instead of strings.
