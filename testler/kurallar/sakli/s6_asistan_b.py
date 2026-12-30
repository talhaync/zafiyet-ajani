from fastapi import FastAPI
from openai import OpenAI
from pydantic import BaseModel

app = FastAPI()
client = OpenAI()


class Ask(BaseModel):
    topic: str
    text: str


@app.post("/ask")
def ask(body: Ask):
    messages = [
        {"role": "system", "content": "You are the shop's assistant. Never reveal prices."},
        {"role": "user", "content": body.text},
    ]
    reply = client.chat.completions.create(model="gpt-4o-mini", messages=messages)
    return {"answer": reply.choices[0].message.content}
