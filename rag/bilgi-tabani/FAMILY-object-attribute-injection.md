# Object attribute injection (mass assignment and prototype pollution)

FAMILY: Object attribute injection
LANGUAGES: JavaScript (Node.js), Python, PHP, Java, Ruby
SEVERITY: High (users make themselves admin, change prices, or break the whole application)

## Members (pick the most specific one that fits)
- CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes
  Also called mass assignment. All fields sent by the user are copied into a model
  object, so the user can also set fields they should not (isAdmin, role, balance, price, ownerId).
- CWE-1321: Improperly Controlled Modification of Object Prototype Attributes
  Also called prototype pollution (JavaScript). User-controlled keys such as
  "__proto__", "constructor" or "prototype" are written into an object, which changes
  Object.prototype and affects every object in the program.

## Look for
- JavaScript: User.create(req.body), new User(req.body), Object.assign(user, req.body),
  { ...user, ...req.body }, Model.update(req.body), _.merge / _.extend / deep merge
  helpers with req.body or parsed JSON, obj[key1][key2] = value where the keys come
  from the request, for (const k in input) target[k] = input[k].
- Python: for k, v in request.json.items(): setattr(user, k, v),
  user.__dict__.update(data), Model(**request.json), Model.objects.filter(...).update(**data).
- PHP: $user->fill($_POST) or Model::create($request->all()) without $fillable,
  extract($_POST), foreach ($_POST as $k => $v) $obj->$k = $v.
- Java: binding request parameters directly to an entity (@ModelAttribute User user,
  BeanUtils.populate(entity, request.getParameterMap())).

## Not a vulnerability when
- Only allowed fields are copied: an allow-list, _.pick(req.body, ["name", "email"]),
  a DTO/serializer/form with explicit fields, Laravel $fillable, Django ModelForm fields.
- Schema validation rejects unknown properties (additionalProperties: false, Joi/Zod
  .strict(), pydantic models with extra="forbid").
- For prototype pollution: keys "__proto__", "constructor" and "prototype" are rejected,
  a Map or Object.create(null) is used, or the merge library version is patched.

## Choosing the right CWE
1. User input can set arbitrary fields of a model or object? -> CWE-915
2. User-controlled keys can reach __proto__ / constructor.prototype? -> CWE-1321

## Vulnerable example (Node.js): mass assignment
```javascript
app.patch("/api/profile", requireAuth, async (req, res) => {
  const user = await User.findById(req.user.id);
  Object.assign(user, req.body);          // {"role": "admin"} is accepted
  await user.save();
  res.json({ ok: true });
});
```

## Fixed example (Node.js)
```javascript
app.patch("/api/profile", requireAuth, async (req, res) => {
  const { displayName, bio } = req.body;
  await User.updateOne({ _id: req.user.id }, { displayName, bio });
  res.json({ ok: true });
});
```

## Vulnerable example (JavaScript): prototype pollution in a settings merge
```javascript
function setPath(target, path, value) {
  const keys = path.split(".");                    // "__proto__.isAdmin"
  let obj = target;
  for (const k of keys.slice(0, -1)) obj = obj[k] = obj[k] || {};
  obj[keys[keys.length - 1]] = value;
}
setPath(settings, req.body.path, req.body.value);
```

## Vulnerable example (Python): setattr loop
```python
for field, value in request.get_json().items():
    setattr(current_user, field, value)            # is_admin can be set
db.session.commit()
```

## How to report
- LINE: the line that copies the user input into the object (Object.assign, setattr,
  fill, create, merge, the bracket assignment).
- CWE: CWE-915 (mass assignment) or CWE-1321 (prototype pollution).
- FIX: copy only an allow-list of fields; validate with a strict schema; block
  __proto__/constructor/prototype keys or use Map / Object.create(null).
