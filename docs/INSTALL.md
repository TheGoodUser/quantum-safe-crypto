# Installation guide (Windows + WSL2, no prior experience needed)

This guide takes you from a Windows laptop to a finished benchmark. Every command is
followed by a short explanation. Type the commands exactly; you can paste into the
Ubuntu window with a right-click.

## 1. Install WSL2 with Ubuntu (once per computer)

Skip this section if you already have an "Ubuntu" app.

1. Click Start, type **PowerShell**, right-click it and choose **Run as administrator**.
2. Run:

   ```powershell
   wsl --install -d Ubuntu-24.04
   ```

   This turns on the Windows Subsystem for Linux and downloads Ubuntu 24.04.
3. Restart Windows when asked. Ubuntu opens by itself afterwards (otherwise start it from
   the Start menu) and asks for a **user name and password**. Choose something simple
   and remember the password: Ubuntu asks for it whenever a command starts with `sudo`.
   Nothing appears on screen while you type a password; that is normal.

## 2. Copy the project into Ubuntu

Keep the project inside Ubuntu's own disk, not on `C:` (building from `/mnt/c/...` is
slow and can break file permissions).

1. In File Explorer, open `\\wsl$\Ubuntu-24.04\home\<your user name>` (or click "Linux"
   in the left panel, then `home`, then your name).
2. Copy `quantum-safe-crypto.zip` into that folder.
3. In the Ubuntu window:

   ```bash
   sudo apt update && sudo apt install -y unzip
   ```

   Installs the `unzip` tool. `sudo` runs the command as administrator, `apt` is
   Ubuntu's software installer.

   ```bash
   cd ~
   unzip quantum-safe-crypto.zip
   cd quantum-safe-crypto
   ```

   `cd ~` goes to your home folder, `unzip` extracts the archive, and the last `cd` enters
   the project folder. All later commands are run from here.

## 3. Install everything the project needs

```bash
bash setup.sh
```

Installs the C++ compiler, OpenSSL, CMake and Python tools, downloads and builds liboqs
0.16.0 into `third_party/oqs`, installs the plotting library into `.venv`, compiles the
program and runs its self-test. Takes 2 to 10 minutes depending on the internet
connection. It ends with **Set-up finished.** If it stops with an error, read the red
line: it says what went wrong. Running `bash setup.sh` again is safe.

If you also want to rebuild the paper PDF on your own computer:

```bash
bash setup.sh --with-latex
```

(This downloads about 1 GB. You can instead upload the `paper/` folder to Overleaf.)

## 4. Check the installation

```bash
./qsbench doctor
```

Lists each requirement with `[ok]` or `[!!]`. For anything marked `[!!]` it prints the
command that fixes it.

```bash
./qsbench test
```

Runs the self-test (round trips, tampering checks, sizes) and the unit tests. It should
end with **All tests passed.**

## 5. Try the demo

```bash
./qsbench demo
```

Asks for a message (press Enter for the default "I AM PLAIN TEXT"), then shows every step
of encrypting and decrypting it with ML-KEM-512, RSA-2048 and X25519.
`./qsbench demo --pause "your text"` waits for Enter after each scheme, which is handy
when presenting.

## 6. Run the benchmark

Prepare the laptop first:

- plug in the charger;
- Windows Settings > System > Power > Power mode: **Best performance**;
- close the browser and other programs;
- let the laptop sit idle for a minute.

Then:

```bash
./qsbench run --note "RTX 3050 laptop, on AC power, best performance mode"
```

Runs 20 rounds (about 3 minutes; the screen shows progress and the time left). The text
after `--note` is stored with the results so you remember the conditions; change it to
describe your machine. At the end it cross-checks with `openssl speed`, draws the
figures and prints the tables. The results are in a new folder under `results/`, named
after the date, the processor and the number of rounds.

Want even tighter confidence intervals? Use more rounds:

```bash
./qsbench run --rounds 40
```

`Ctrl+C` stops a run early; finished rounds are kept.

## 7. Look at the results

```bash
./qsbench list
./qsbench show
```

`list` shows all stored runs; `show` prints the tables of the newest one (or name a run:
`./qsbench show <folder name>`).

```bash
explorer.exe results
```

Opens the `results` folder in Windows File Explorer, so you can look at the PNG figures
and open the CSV files in Excel.

## 8. Update the paper from your run

```bash
./qsbench paper
```

Writes every number, table and figure in the paper from your newest run (and compares it
with the reference run from the first laptop), then rebuilds `paper/main.pdf` if LaTeX is
installed. Without LaTeX, upload the whole `paper/` folder to Overleaf
(New Project > Upload Project, as a zip) and compile `main.tex` there.

## 9. The browser interface

```bash
./qsbench ui
```

Starts a small local web server. Open <http://127.0.0.1:8000> in your Windows browser
(under WSL it may not open by itself). Keep the Ubuntu window open while you use the page,
and press `Ctrl+C` in it to stop the server.

## Common problems

| Message | What to do |
|---|---|
| `Permission denied` when running `./qsbench` | Run `bash setup.sh` once (it fixes the permissions), or use `sh qsbench ...` |
| `liboqs not found` | Run `bash setup.sh` |
| `could not download liboqs` | Check the internet connection (a college network may block GitHub; try a phone hotspot) |
| `No free port between 8000 and 8009` | Another server is running; close the other Ubuntu window or use `./qsbench ui --port 8080` |
| Results vary a lot between runs | Plug in the charger, use Best performance mode, close other programs, use more rounds |
| `$'\r': command not found` | The files were converted to Windows line endings. Unzip the archive again inside Ubuntu (step 2) |
