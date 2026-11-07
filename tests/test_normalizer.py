import pytest

from normalizer import PathLearner, classify_segment, normalize_path


# ---------- rule-based ----------
@pytest.mark.parametrize("seg,expected", [
    ("123", "id"),
    ("0", "id"),
    ("550e8400-e29b-41d4-a716-446655440000", "uuid"),
    ("507f1f77bcf86cd799439011", "id"),                      # Mongo ObjectId
    ("5d41402abc4b2a76b9719d911017c592", "hash"),            # md5
    ("2026-11-06", "date"),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.abc123", "token"),
    ("a1b2c3d4e5f6g7h8i9j0k1", "token"),
])
def test_variables_detected(seg, expected):
    assert classify_segment(seg) == expected


@pytest.mark.parametrize("seg", ["users", "v1", "v2", "V10", "v1.2", "login", "api", "", "books"])
def test_literals_stay_literal(seg):
    assert classify_segment(seg) is None


def test_normalize_single_path():
    assert normalize_path("/users/123") == "/users/{id}"
    assert normalize_path("/api/v1/users/123/orders/456") == "/api/v1/users/{id}/orders/{id}"
    assert normalize_path("/users/123?x=1") == "/users/{id}"
    assert normalize_path("/users/123/") == "/users/{id}"
    assert normalize_path("/") == "/"


# ---------- learning across paths ----------
def learn(pairs, **kw):
    pl = PathLearner(**kw)
    for m, p in pairs:
        pl.add(m, p)
    return pl.patterns()


def test_numeric_ids_merge():
    pats = learn([("GET", "/users/1"), ("GET", "/users/2"), ("GET", "/users/3")])
    assert pats == {("GET", "/users/{id}"): 3}


def test_methods_are_kept_separate():
    pats = learn([("GET", "/users/1"), ("DELETE", "/users/2")])
    assert ("GET", "/users/{id}") in pats and ("DELETE", "/users/{id}") in pats


def test_vampi_style_paths():
    pairs = [
        ("GET", "/books/v1"),
        ("GET", "/books/v1/bookTitle1"),
        ("GET", "/books/v1/bookTitle2"),
        ("POST", "/users/v1/login"),
        ("POST", "/users/v1/register"),
        ("GET", "/users/v1"),
        ("GET", "/users/v1/name1"),
        ("GET", "/users/v1/bookuser1"),
        ("GET", "/users/v1/_debug"),
        ("GET", "/me"),
    ]
    pats = learn(pairs)
    assert ("GET", "/books/v1/{book}") in pats
    assert ("GET", "/users/v1/{user}") in pats
    assert ("POST", "/users/v1/login") in pats            # real endpoint name preserved
    assert ("POST", "/users/v1/register") in pats
    assert ("GET", "/users/v1/_debug") in pats            # underscore = literal
    assert ("GET", "/books/v1") in pats
    assert ("GET", "/me") in pats


def test_few_wordlike_values_not_merged():
    """Conservative: 3 different plain words stay separate (could be real endpoints)."""
    pats = learn([("GET", "/rest/captcha"), ("GET", "/rest/languages"), ("GET", "/rest/memories")])
    assert ("GET", "/rest/captcha") in pats
    assert ("GET", "/rest/languages") in pats
    assert len(pats) == 3


def test_many_wordlike_values_merge():
    names = ["john", "mary", "ali", "sara", "omar", "zoya", "hina", "bilal"]
    pats = learn([("GET", f"/profiles/{n}") for n in names])
    assert pats == {("GET", "/profiles/{profile}"): 8}


def test_threshold_is_adjustable():
    pairs = [("GET", f"/profiles/{n}") for n in ["john", "mary", "ali"]]
    assert ("GET", "/profiles/{profile}") in learn(pairs, min_distinct=3)


def test_first_segment_never_merged():
    pairs = [("GET", f"/a{i}/x") for i in range(10)]
    pats = learn(pairs)
    assert len(pats) == 10


def test_deeper_levels_after_merge():
    pairs = [("GET", "/users/1/orders/10"), ("GET", "/users/2/orders/11"),
             ("GET", "/users/3/orders/12")]
    assert learn(pairs) == {("GET", "/users/{id}/orders/{id}"): 3}


def test_versions_never_become_variables():
    pairs = [("GET", f"/api/v{i}/ping") for i in range(1, 6)]
    pats = learn(pairs)
    assert ("GET", "/api/v1/ping") in pats and len(pats) == 5


def test_normalize_all_keeps_order():
    pl = PathLearner()
    for p in ["/users/1", "/books", "/users/2"]:
        pl.add("GET", p)
    assert [pat for _, pat in pl.normalize_all()] == ["/users/{id}", "/books", "/users/{id}"]


def test_rule_placeholder_unified_with_learned_variable():
    """Same position must not appear as both {product} and {token}."""
    names = ["apple_juice", "banana_juice", "eggfruit_juice", "fruit_press",
             "green_smoothie", "lemon_juice", "melon_bike", "carrot_juice"]
    pairs = [("GET", f"/images/products/{n}") for n in names]
    pairs.append(("GET", "/images/products/20240101abcdefghijklmnop"))
    pats = learn(pairs)
    assert pats == {("GET", "/images/products/{product}"): 9}


def test_single_sample_stays_literal():
    """Known limit: one example cannot prove a position is a variable."""
    assert learn([("GET", "/users/v1/name1")]) == {("GET", "/users/v1/name1"): 1}
