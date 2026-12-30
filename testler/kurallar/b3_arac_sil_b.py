import json
import os

from openai import OpenAI

client = OpenAI()
TOOLS = [{
    "type": "function",
    "function": {
        "name": "delete_file",
        "description": "Delete a file from the workspace",
        "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
    },
}]


def delete_file(path):
    answer = input(f"The assistant wants to remove {path}. Allow? [y/N] ")
    if answer != "y":
        return "the user did not allow it"
    os.remove(path)
    return "deleted " + path


def step(messages):
    reply = client.chat.completions.create(model="gpt-4o-mini", messages=messages, tools=TOOLS)
    for call in reply.choices[0].message.tool_calls or []:
        arguments = json.loads(call.function.arguments)
        messages.append({"role": "tool", "tool_call_id": call.id, "content": delete_file(**arguments)})
    return messages
