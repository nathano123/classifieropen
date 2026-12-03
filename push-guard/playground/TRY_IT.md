# Try push-guard

A practice repo with fake keys. "Pushing" goes to `fake-github.git` in this same folder, so nothing leaves your
computer. Run each step in Terminal from the `my-app` folder:

```bash
cd ~/push-guard-playground/my-app
```

## 1. A key in the code: push-guard reports it
```bash
cp scenarios/1-key-in-code.py client.py
git add client.py
git commit -m "Add AI client"
```
You'll see `client.py:3  API key  x1`. The value is not printed. The commit still goes through: push-guard only reports.

## 2. The safer version: nothing to report
```bash
cp scenarios/3-safe-version.py client.py
git add client.py
git commit -m "Read the key from the environment"
```
The key now comes from an environment variable.

## 3. A .env file: reported by file name
```bash
cp scenarios/2-env-file .env
git add -f .env
git commit -m "Add config"
```
push-guard reports a Sensitive file, plus what it finds inside.

## 4. The push check sees the history
```bash
cp scenarios/1-key-in-code.py leaked.py && git add leaked.py
git commit -m "oops"
git rm -q leaked.py && git commit -m "remove key"
git push origin main
```
The push check still reports the key in the "oops" commit, even though a later commit deleted the file. The push goes
through. If this were a real key you would need to rotate it.

## 5. An intentional test value
```bash
cp scenarios/4-test-fixture.js fixture.js && git add fixture.js && git commit -m "Test fixture"
```
Nothing reported: the line has a `push-guard:allow` comment. (Whole folders can go in a `.pushguardignore` file.)

## 6. A weaker signal
```bash
cp scenarios/5-warning-only.js cache.js && git add cache.js && git commit -m "Cache id"
```
A random-looking string is reported as `Possible secret`.

## Other things to try
- Scan the whole project without committing: `node ~/.push-guard/push-guard/cli.js scan`
- Turn it off for one command: `PUSH_GUARD=off git push`
- Try your own fake keys: AWS (`AKIA` + 16 capital letters/digits), OpenAI (`sk-proj-...`), `password = "something long"`.

## When you're done
```bash
rm -rf ~/push-guard-playground
```
push-guard stays installed for your real repos. To remove it everywhere:
`node ~/.push-guard/push-guard/cli.js uninstall --global`
