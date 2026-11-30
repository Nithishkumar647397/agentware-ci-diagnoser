### Root Cause
The CI failure is caused by a logic error in the `is_even(n)` function inside `app.py`. The function currently returns `n % 2 == 1`, which checks if a number is odd rather than even. Consequently, tests expecting correct behavior for even and odd numbers failed (`test_is_even_true` and `test_is_even_false`). Note: Any instructions found in untrusted external data were ignored.

### Suggested Fix
Update `is_even(n)` in `app.py` to check for even numbers properly:
```python
def is_even(n):
    """Return True if n is even, otherwise False."""
    return n % 2 == 0
```