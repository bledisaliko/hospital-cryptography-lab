# Hospital cryptography lab

Two simulated hospitals exchange a fictional patient update. Hospital A encrypts the update for Hospital B, then signs a glucose result. When the result changes from 6.5 to 16.5 mmol/L, the original signature fails.

## Run it

From the project folder, run:

```sh
python -m pip install cryptography
python lab6_hospitals.py
```

The script also shows two ways to establish a session key. First, A sends B an AES key encrypted with RSA and uses AES-GCM for a 5,200-byte dataset. Then both hospitals use X25519 to derive a matching key independently.

Both hospitals run on the same computer. Each run creates fresh keys in temporary folders and removes the folders when it finishes.
