# Generated from rattle/trust/src/lib.rt. Run export.py to update.
SOURCE_SHA256 = "1ce1ad8458d74c28152ce64f142d48e9a725ed0456c9641eb704f2321c6fe8e2"


def price(quote, cap, charge):
    if cap < quote:
        return 1
    if quote < charge:
        return 2
    if charge < quote:
        return 3
    return 0


def delivery(billing, risk, pending, defects, age, limit):
    if 0 < billing:
        return 1
    if 0 < risk:
        return 2
    if 0 < pending:
        return 3
    if 0 < defects:
        return 4
    if limit < age:
        return 5
    return 0


def admit(size, used):
    if size < 1:
        return 0
    if 10 < size:
        return 0
    if used < 100:
        return 1
    return 0
