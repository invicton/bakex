# SPDX-License-Identifier: Apache-2.0
"""Local Linux desktop front end for the same CLI that CI and agents use."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryFile


def main() -> None:
    import tkinter as tk
    from tkinter import filedialog, ttk

    window = tk.Tk()
    window.title("BakeX image builder")
    frame = ttk.Frame(window, padding=16)
    frame.grid(sticky="nsew")
    recipe = tk.StringVar()
    destination = tk.StringVar(value=str(Path.home() / "BakeX-images"))
    message = tk.StringVar(value="Choose an OS blueprint or Containerfile.")
    result = tk.Text(frame, width=80, height=9, wrap="word")

    def select_file():
        value = filedialog.askopenfilename(title="Choose an OS blueprint or Containerfile")
        if value:
            recipe.set(value)

    def select_output():
        value = filedialog.askdirectory(title="Choose output directory")
        if value:
            destination.set(value)

    def build():
        if not Path(recipe.get()).is_file() or not destination.get().strip():
            message.set("Select a recipe file and output directory.")
            return
        output = TemporaryFile()
        log = TemporaryFile()
        command = [
            sys.executable,
            "-m",
            "bakex.cli",
            "build",
            recipe.get(),
            "--output-dir",
            destination.get(),
            "--json",
        ]
        try:
            proc = subprocess.Popen(command, stdout=output, stderr=log)
        except OSError as exc:
            output.close()
            log.close()
            message.set(str(exc))
            return
        button.state(["disabled"])
        message.set("Building…")
        result.delete("1.0", "end")
        window.protocol("WM_DELETE_WINDOW", lambda: message.set("A build is running. Keep this window open."))

        def poll():
            if proc.poll() is None:
                window.after(250, poll)
                return
            output.seek(0)
            stdout = output.read().decode(errors="replace")
            output.close()
            try:
                record = json.loads(stdout)
                detail = record.get("artifact_id") or record.get("error") or stdout
            except ValueError:
                detail = stdout
            if proc.returncode:
                log.seek(max(0, log.seek(0, 2) - 4000))
                detail += "\n" + log.read().decode(errors="replace")
            log.close()
            result.insert("end", detail.strip())
            message.set("Build complete" if proc.returncode == 0 else "Build failed")
            button.state(["!disabled"])
            window.protocol("WM_DELETE_WINDOW", window.destroy)

        poll()

    for row, (label, value, browse) in enumerate(
        [("Recipe", recipe, select_file), ("Output directory", destination, select_output)]
    ):
        ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", padx=4, pady=4)
        ttk.Entry(frame, textvariable=value, width=52).grid(row=row, column=1)
        ttk.Button(frame, text="Browse…", command=browse).grid(row=row, column=2, padx=4)
    button = ttk.Button(frame, text="Build image", command=build)
    button.grid(row=2, column=0, pady=8)
    ttk.Label(frame, textvariable=message).grid(row=2, column=1, sticky="w")
    result.grid(row=3, column=0, columnspan=3)
    window.mainloop()
