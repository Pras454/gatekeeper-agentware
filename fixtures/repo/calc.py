"""Tiny calculator used as Gatekeeper's sandbox fixture.

Two edge cases are intentionally broken so the demo run has a real
failure to reproduce and fix: division by zero and empty average.
"""


def add(a, b):
    return a + b


def divide(a, b):
    return a / b


def average(numbers):
    return sum(numbers) / len(numbers)
