# XML entity problems: XXE and entity expansion

FAMILY: XML parser configuration
LANGUAGES: Java, PHP, Python, C/C++ (libxml2), C#, JavaScript (libxmljs)
SEVERITY: High (reading local files, SSRF, denial of service)

## Members (pick the most specific one that fits)
- CWE-611: Improper Restriction of XML External Entity Reference
  Also called XXE. The parser accepts a DOCTYPE with an external entity such as
  <!ENTITY x SYSTEM "file:///etc/passwd"> and puts the file (or a URL's content)
  into the document. This is the usual answer.
- CWE-776: Improper Restriction of Recursive Entity References in DTDs
  Also called Billion Laughs or XML bomb. Nested entities expand to gigabytes and
  exhaust memory or CPU (denial of service).

## Example attack document
```xml
<?xml version="1.0"?>
<!DOCTYPE order [ <!ENTITY x SYSTEM "file:///etc/passwd"> ]>
<order><note>&x;</note></order>
```

## Look for
- XML from an untrusted source (request body, upload, SOAP message, SVG/DOCX/XLSX file)
  parsed with DTDs or entities enabled:
  - Java: DocumentBuilderFactory, SAXParserFactory, XMLReader, XMLInputFactory (StAX),
    TransformerFactory, SchemaFactory, JAXB Unmarshaller created with default settings
    and no setFeature(...) calls that disable DOCTYPE or external entities.
  - PHP: simplexml_load_string / DOMDocument::loadXML with LIBXML_NOENT or LIBXML_DTDLOAD;
    libxml_disable_entity_loader(false) in old code.
  - Python: lxml etree.XMLParser(resolve_entities=True, load_dtd=True or no_network=False),
    xml.sax with feature_external_ges enabled.
  - C/C++ libxml2: xmlReadMemory / xmlReadFile / xmlCtxtReadDoc with XML_PARSE_NOENT or XML_PARSE_DTDLOAD.
  - C#: XmlReaderSettings with DtdProcessing.Parse, XmlDocument with an XmlUrlResolver.
  - Node.js: libxmljs.parseXml(xml, { noent: true }).

## Not a vulnerability when
- DOCTYPE is disallowed:
  factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) (Java).
- External entities and DTD loading are switched off:
  setFeature("http://xml.org/sax/features/external-general-entities", false) and
  setFeature("http://xml.org/sax/features/external-parameter-entities", false);
  xmlInputFactory.setProperty(XMLInputFactory.SUPPORT_DTD, false).
- Python uses defusedxml, or the standard library xml.etree.ElementTree (it does not
  load external entities; defusedxml is still recommended for untrusted XML).
- PHP 8 or newer is used without LIBXML_NOENT / LIBXML_DTDLOAD.
- The XML comes only from a trusted local file that users cannot change.

## Choosing the right CWE
1. External entity (SYSTEM / PUBLIC with file:// or http://) can be used? -> CWE-611
2. Only nested entity expansion without limits (denial of service)? -> CWE-776
3. Not sure, but untrusted XML is parsed with DTDs enabled? -> CWE-611
4. XML text built by concatenating input (no parser problem)? -> CWE-91 (see the
   LDAP/XPath/XML injection family).

## Vulnerable example (Java): XML upload
```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
Document doc = dbf.newDocumentBuilder().parse(request.getInputStream());
String note = doc.getElementsByTagName("note").item(0).getTextContent();
```

## Fixed example (Java)
```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setXIncludeAware(false);
dbf.setExpandEntityReferences(false);
Document doc = dbf.newDocumentBuilder().parse(request.getInputStream());
```

## Vulnerable example (PHP)
```php
$doc = new DOMDocument();
$doc->loadXML(file_get_contents('php://input'), LIBXML_NOENT | LIBXML_DTDLOAD);
```

## Vulnerable example (Python, lxml)
```python
parser = etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False)
invoice = etree.fromstring(uploaded.read(), parser)
```
Fix: defusedxml.ElementTree.fromstring(data), or
etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True).

## How to report
- LINE: the line that parses the untrusted XML (or the line that creates the unsafe parser settings).
- CWE: CWE-611 (external entities) or CWE-776 (entity expansion).
- FIX: disallow DOCTYPE declarations; disable external entities and DTD loading;
  use a hardened parser such as defusedxml.
