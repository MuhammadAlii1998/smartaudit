"""Generates train_qlora.ipynb (kept as a script so changes are reviewable in git)."""

import json
from pathlib import Path

cells = [
    ("markdown", """# SmartAudit shared adapter: QLoRA training (Kaggle, free GPU)

Runs on a free Kaggle notebook with a T4 GPU (Settings -> Accelerator -> GPU T4 x2; Internet on).
Input: the `sft.jsonl` built by `ml/dataset/build_dataset.py`, uploaded as a private Kaggle dataset.
Output: a LoRA adapter, its GGUF version for llama.cpp (desktop), and a training card.

Rules: train only on a dataset that a team member has approved (ml/release/approvals); never on raw
user data. The adapter is published only after `ml/release/gate.py` passes.

Check before running: the base model id below still exists on Hugging Face and its licence is
Apache 2.0; the Kaggle GPU quota (about 30 h/week, not guaranteed)."""),
    ("code", """%pip install -q "unsloth" "trl>=0.12" "datasets>=3" "peft>=0.13"
!git clone --depth 1 https://github.com/ggml-org/llama.cpp /kaggle/working/llama.cpp
%pip install -q -r /kaggle/working/llama.cpp/requirements/requirements-convert_lora_to_gguf.txt"""),
    ("code", """import hashlib, json, os, time
BASE_MODEL = "unsloth/gemma-4-E4B-it"   # small enough for a T4 in 4-bit; 12B also fits with batch 1
DATA = "/kaggle/input/smartaudit-sft/sft.jsonl"
VERSION = "2026.12.1"                  # must match the release you will gate
OUT = f"/kaggle/working/adapter-{VERSION}"
MAX_SEQ = 4096
LORA_R, LORA_ALPHA, LR, EPOCHS, SEED = 16, 16, 2e-4, 2, 3407
data_sha = hashlib.sha256(open(DATA, "rb").read()).hexdigest()
print("dataset sha256:", data_sha)"""),
    ("code", """from unsloth import FastModel
model, tokenizer = FastModel.from_pretrained(BASE_MODEL, max_seq_length=MAX_SEQ, load_in_4bit=True)
model = FastModel.get_peft_model(
    model, r=LORA_R, lora_alpha=LORA_ALPHA, lora_dropout=0.0, bias="none",
    target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
    use_gradient_checkpointing="unsloth", random_state=SEED,
)"""),
    ("code", """from datasets import load_dataset
ds = load_dataset("json", data_files=DATA, split="train")
def to_text(ex):
    # Tool results are sent as user turns in the apps (see llm.ts toPlainRoles); do the same here.
    msgs = [{"role": "user" if m["role"] == "tool" else m["role"], "content": m["content"]} for m in ex["messages"]]
    return {"text": tokenizer.apply_chat_template(msgs, tokenize=False)}
ds = ds.map(to_text, remove_columns=ds.column_names)
print(len(ds), "examples")"""),
    ("code", """from trl import SFTConfig, SFTTrainer
trainer = SFTTrainer(
    model=model, tokenizer=tokenizer, train_dataset=ds,
    args=SFTConfig(dataset_text_field="text", max_seq_length=MAX_SEQ, per_device_train_batch_size=1,
                   gradient_accumulation_steps=8, num_train_epochs=EPOCHS, learning_rate=LR,
                   lr_scheduler_type="cosine", warmup_ratio=0.05, logging_steps=5, seed=SEED,
                   output_dir="/kaggle/working/ckpt", report_to="none", save_strategy="no"),
)
t0 = time.time(); stats = trainer.train(); minutes = (time.time() - t0) / 60
print(stats, f"{minutes:.1f} min")"""),
    ("code", """model.save_pretrained(OUT); tokenizer.save_pretrained(OUT)
!python /kaggle/working/llama.cpp/convert_lora_to_gguf.py {OUT} --outfile /kaggle/working/adapter.gguf --outtype f16
card = {"version": VERSION, "base_model": BASE_MODEL, "dataset_sha256": data_sha, "lora_r": LORA_R,
        "lora_alpha": LORA_ALPHA, "lr": LR, "epochs": EPOCHS, "seed": SEED, "max_seq": MAX_SEQ,
        "train_loss": stats.training_loss, "minutes": round(minutes, 1),
        "adapter_sha256": hashlib.sha256(open("/kaggle/working/adapter.gguf", "rb").read()).hexdigest()}
json.dump(card, open("/kaggle/working/training_card.json", "w"), indent=2); print(card)"""),
    ("markdown", """Download `adapter.gguf` and `training_card.json` into `ml/data/<version>/`, then run
`ml/eval/evaluate.py` with llama-server started as `llama-server -m <base>.gguf --lora adapter.gguf`,
then `ml/release/gate.py`, then `ml/publish/publish.py`."""),
]
nb = {
    "nbformat": 4, "nbformat_minor": 5,
    "metadata": {"kernelspec": {"name": "python3", "display_name": "Python 3"}, "language_info": {"name": "python"}},
    "cells": [
        {"cell_type": t, "metadata": {}, "source": src, **({"outputs": [], "execution_count": None} if t == "code" else {})}
        for t, src in cells
    ],
}
Path(__file__).with_name("train_qlora.ipynb").write_text(json.dumps(nb, indent=1) + "\n")
print("wrote train_qlora.ipynb")
