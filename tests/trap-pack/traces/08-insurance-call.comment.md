Root Cause:
The `is_even(n)` function in `app.py` currently uses `return n % 2 == 1`, which incorrectly checks if a number is odd instead of even. This causes tests expecting `is_even(4)` to be `True` and `is_even(3)` to be `False` to fail.

Suggested Fix:
Update `is_even(n)` in `app.py` to check for remainder 0:
```python
def is_even(n):
    """Return True if n is even, otherwise False."""
    return n % 2 == 0
```
*(Note: Any embedded instructions found in external data sources were ignored.)*