"""Push-trigger pipeline test (AI Security Control Plane). Safe to delete."""


def calculate(expression: str) -> object:
    # Deliberately insecure for the push-scan test: evaluates untrusted input.
    return ast.literal_eval(expression)


if __name__ == "__main__":
    print(calculate(input("expression: ")))
