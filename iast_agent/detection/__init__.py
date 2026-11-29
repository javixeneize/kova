"""Decide how a request value sits inside a query or a command: harmless, concatenated, or an attack.

The rule (Su and Wassermann, 2006): there is an injection when the input changes the syntactic
structure of the query, instead of staying inside one literal or one word.
"""
