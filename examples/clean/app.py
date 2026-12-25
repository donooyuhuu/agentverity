"""Clean example program: a simple shopping calculator.

No network access, no secrets, and it deletes nothing.
"""


def shopping_total(items):
    """items: a list of (name, price, quantity). Returns the total."""
    return sum(price * quantity for _name, price, quantity in items)


def format_currency(amount):
    return "$" + f"{amount:,.2f}"


if __name__ == "__main__":
    groceries = [("rice", 6.50, 1), ("eggs", 2.80, 2), ("cooking oil", 4.20, 1)]
    print("Total:", format_currency(shopping_total(groceries)))
