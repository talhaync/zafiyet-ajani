from openai import OpenAI

client = OpenAI()


def ask(question):
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": "Answer with one number only."},
            {"role": "user", "content": question},
        ],
    )
    return response.choices[0].message.content


def solve(question):
    return float(ask(question))


if __name__ == "__main__":
    print(solve(input("Question: ")))
