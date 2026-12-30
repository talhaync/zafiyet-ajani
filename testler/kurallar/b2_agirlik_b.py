import sys

import torch
from torch import nn


def load_weights(path):
    model = nn.Linear(16, 2)
    state = torch.load(path, map_location="cpu", weights_only=True)
    model.load_state_dict(state)
    return model


if __name__ == "__main__":
    print(load_weights(sys.argv[1]))
