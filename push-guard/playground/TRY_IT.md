# Try push-guard

A practice repo with fake keys. "Pushing" goes to `fake-github.git` in this same folder, so nothing leaves your
computer. Run each step in Terminal from the `my-app` folder:

```bash
cd ~/push-guard-playground/my-app
```

## 1. A key in the code: push-guard stops the commit
```bash
cp scenarios/1-key-in-code.py client.py
git add client.py
git commit -m "Add AI client"
```
You'll see the key (masked) with `client.py:3`, and **Commit anyway? [y/N]**. Press **Enter** (= No).
Nothing is committed. Check: `git log --oneline` still shows only "Initial commit".

## 2. Fix it the right way: commit goes through
```bash
cp scenarios/3-safe-version.py client.py
git add client.py
git commit -m "Add AI client"
```
No question: the key now comes from an environment variable.

## 3. A .env file: stopped by file name
```bash
cp scenarios/2-env-file .env
git add .env
git commit -m "Add config"
```
push-guard flags the `.env` file, the database password and the Stripe key. Press Enter, then undo the staging:
```bash
git restore --staged .env
echo ".env" >> .gitignore && git add .gitignore && git commit -m "Ignore .env"
```

## 4. The push check catches what slipped through
Say someone said **y** to a key, then deleted it in the next commit, thinking that's enough:
```bash
cp scenarios/1-key-in-code.py leaked.py && git add leaked.py
PUSH_GUARD=allow git commit -m "oops"
git rm -q leaked.py && git commit -m "remove key"
git push origin main
```
The push check still finds the key in the "oops" commit: once pushed, it would be in the history forever.
Press Enter to cancel the push. To clean it up for real: `git reset --hard HEAD~2` (drops both commits).

## 5. An intentional test value
```bash
cp scenarios/4-test-fixture.js fixture.js && git add fixture.js && git commit -m "Test fixture"
```
Goes through: the line has a `push-guard:allow` comment. (Whole folders can go in a `.pushguardignore` file.)

## 6. A warning that doesn't stop you
```bash
cp scenarios/5-warning-only.js cache.js && git add cache.js && git commit -m "Cache id"
```
push-guard shows ⚠ for a random-looking string but lets the commit through.

## 7. Push everything that's left
```bash
git push origin main
```
Clean push, no questions.

## Other things to try
- Scan the whole project without committing: `node ~/.push-guard/push-guard/cli.js scan`
- Turn it off for one command: `PUSH_GUARD=off git push`
- Try it in a GUI app (GitHub Desktop, VS Code): with no terminal to ask, a secret stops the commit and the
  message explains how to override.
- Try your own fake keys: AWS (`AKIA` + 16 capital letters/digits), OpenAI (`sk-proj-...`), a `-----BEGIN PRIVATE KEY-----`
  block, `password = "something long"`.

## When you're done
```bash
rm -rf ~/push-guard-playground
```
push-guard stays installed for your real repos. To remove it everywhere:
`node ~/.push-guard/push-guard/cli.js uninstall --global`
