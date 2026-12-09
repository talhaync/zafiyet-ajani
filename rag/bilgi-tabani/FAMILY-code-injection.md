# Code injection (eval, templates, expression languages, reflection)

FAMILY: Code injection
LANGUAGES: Python, JavaScript, PHP, Java, Ruby
SEVERITY: Critical (attacker code runs inside the application)

## Members (pick the most specific one that fits)
- CWE-94: Improper Control of Generation of Code
  Also called code injection. Input becomes part of program code that is then run.
  General answer for this family.
- CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code
  Also called eval injection. Input reaches eval(), exec(), new Function(),
  setTimeout("string"), PHP eval(), assert("string").
- CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine
  Also called server-side template injection (SSTI). Input is used AS the template
  (Jinja2, Twig, Freemarker, Velocity, Handlebars), not as a value inside it.
- CWE-917: Improper Neutralization of Special Elements used in an Expression Language Statement
  Also called EL injection. Input reaches an expression language (JSP EL, Spring SpEL, OGNL).
- CWE-470: Use of Externally-Controlled Input to Select Classes or Code
  Also called unsafe reflection. Input chooses which class or method to load or call
  (Class.forName(param), getattr(module, param)).

## Look for
- Python: eval(), exec(), compile() with input; render_template_string(user_text);
  jinja2.Template(user_text); getattr(obj, user_value)().
- JavaScript: eval(), new Function(input), setTimeout/setInterval with a string,
  vm.runInNewContext(input), template engines compiling user text.
- PHP: eval(), assert() with a string, create_function(), preg_replace with /e,
  include/require of a user-chosen file (often labelled CWE-98).
- Java: ScriptEngine.eval(input), SpEL parser.parseExpression(input),
  Class.forName(input).newInstance(), Method.invoke with a user-chosen name.

## Not a vulnerability when
- Input is passed as DATA to a fixed template: render_template("page.html", name=x)
  or template.render(name=x) with a template written by the developer.
- ast.literal_eval() (Python) or JSON.parse() is used to read data instead of eval().
- The class, method or attribute name is checked against a fixed allow-list.
- The evaluated string is a constant written by the developer.

## Choosing the right CWE
1. eval/exec-style call with input? -> CWE-95 (CWE-94 also acceptable)
2. Input used as a template? -> CWE-1336
3. Input inside an expression language? -> CWE-917
4. Input selects a class/method/attribute? -> CWE-470
5. Other ways of generating code from input? -> CWE-94

## Vulnerable example (Python): calculator
```python
def calculate(expression):
    return eval(expression)        # "__import__('os').system('id')" runs a command
```

## Fixed example (Python)
```python
import ast, operator
OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv}

def calculate(expression):
    def ev(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in OPS:
            return OPS[type(node.op)](ev(node.left), ev(node.right))
        raise ValueError("not allowed")
    return ev(ast.parse(expression, mode="eval").body)
```

## Vulnerable example (Python, Flask): SSTI
```python
@app.route("/hello")
def hello():
    greeting = request.args.get("msg", "Hello")
    return render_template_string("<p>" + greeting + "</p>")   # "{{7*7}}" -> 49
```
Fix: render_template_string("<p>{{ msg }}</p>", msg=greeting)

## Vulnerable example (JavaScript)
```javascript
const filterFn = new Function("item", "return " + req.query.filter);
```

## Vulnerable example (Java): unsafe reflection
```java
String handler = request.getParameter("handler");
Object h = Class.forName("com.shop.handlers." + handler).getDeclaredConstructor().newInstance();
```

## How to report
- LINE: the line where the input reaches eval / the template engine / the expression parser / reflection.
- CWE: CWE-95, CWE-1336, CWE-917, CWE-470 or CWE-94 as above.
- FIX: never evaluate input as code; pass input as data to fixed templates;
  use a safe parser (ast.literal_eval, JSON.parse); use an allow-list for names.
