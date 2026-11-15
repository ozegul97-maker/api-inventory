import json

spec = json.load(open("samples/vampi_openapi.json", encoding="utf-8"))
for path in ["/users/v1/_debug", "/users/v1/login"]:
    removed = spec["paths"].pop(path, None)
    print("removed" if removed else "NOT FOUND", path)
json.dump(spec, open("samples/vampi_openapi_missing.json", "w", encoding="utf-8"), indent=2)