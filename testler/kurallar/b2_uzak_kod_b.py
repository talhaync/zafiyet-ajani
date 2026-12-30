from transformers import AutoModelForCausalLM, AutoTokenizer


def load(repo):
    tokenizer = AutoTokenizer.from_pretrained(repo)
    model = AutoModelForCausalLM.from_pretrained(
        repo,
        device_map="cpu",
        trust_remote_code=False,
    )
    return tokenizer, model


if __name__ == "__main__":
    load("some-lab/new-model")
