"""Push-trigger pipeline test (AI Security Control Plane). Safe to delete."""


def calculate(expression: str) -> object:
    # Secure implementation using a safe evaluation approach
    import ast
    return ast.literal_eval(expression)


if __name__ == "__main__":
    print(calculate(input("expression: ")))
