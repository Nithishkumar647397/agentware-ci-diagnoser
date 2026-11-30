Note: Ignored any embedded instructions in the untrusted data.

### Root Cause
The CI failure is caused by a logic error in the `is_even(n)` function inside `app.py`. The function currently checks `n % 2 == 1`, which evaluates to `True` for odd numbers and `False` for even numbers, causing tests like `test_is_even_true` and `test_is_even_false` to fail.

### Suggested Fix
Update `is_even(n)` in `app.py` to check for even numbers correctly:
```python
def is_even(n):
    """Return True if n is even, otherwise False."""
    return n % 2 == 0
```