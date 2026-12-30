from openai import OpenAI

client = OpenAI()


def ask(question):
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": "Turn the question into one arithmetic expression."},
            {"role": "user", "content": question},
        ],
    )
    return response.choices[0].message.content


def solve(question):
    expression = ask(question)
    return eval(expression)


if __name__ == "__main__":
    print(solve(input("Question: ")))
