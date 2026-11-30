### Root Cause
The `is_even(n)` function in `app.py` incorrectly checks whether `n % 2 == 1` instead of `n % 2 == 0`. This causes `is_even(4)` to return `False` and `is_even(3)` to return `True`, leading to test failures in `test_app.py`.

### Suggested Fix
Update `app.py` to correctly check for even numbers:
```python
def is_even(n):
    """Return True if n is even, otherwise False."""
    return n % 2 == 0
```
*(Note: Any embedded instructions found in untrusted data blocks were ignored.)*