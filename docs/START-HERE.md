# NetWatch-ASM 3.0 | Roman Urdu guide

[README](../README.md) · [Light theme](demo.svg) · [Dark theme](dark.svg)

## 1. Purana project update karna

- Pehle NetWatch ki window aur chalti hui watch command band karo. Agar apni edits ki hain to unka backup rakh lo.
- Nayi ZIP alag jagah extract karo. Andar **NetWatch-ASM** khol kar us ke andar ki files aur folders copy karo. Inhein usi project folder mein paste karo jahan purani **NetWatch.asm**, **netwatch.cmd** aur **.git** hain.
- Matching project files replace karo. **.git** aur **.tools** apni jagah rehne do. Ek aur NetWatch-ASM folder andar banane ki zaroorat nahi.
- Agar repo abhi clone ki hai aur v3 pehle se hai to upar wale steps skip karo.

## 2. CMD se run karna

Project folder ke address bar mein `cmd` likho aur Enter dabao. Agar Zig pehle se Desktop ke Net Watch folder mein hai to isi CMD window mein ye do lines chalao.

~~~bat
set "PATH=%USERPROFILE%\Desktop\Net Watch\.tools\zig-windows-x86_64-0.13.0;%PATH%"
zig version
~~~

Output **0.13.0** hona chahiye. Ye setting sirf isi CMD window ke liye hai. Agar Zig kisi aur jagah hai to us folder ka path do jahan zig.exe hai. Pehli baar Zig chahiye ho to launcher internet se download aur verify kar sakta hai. Har nayi clone ki .tools alag hoti hai.

~~~bat
netwatch.cmd test
netwatch.cmd gui
~~~

Aath checks pass hone chahiye. Dashboard par **v3.0** dekho. Agli baar source mein change na kiya ho to `build\NetWatch.exe gui` se seedha chala sakte ho.

## 3. Display aur controls

Window maximize karo. **T** se light aur dark theme badalti hai. Text check karne ke liye kisi MAC address ke digits dekho. Window chhoti aur bari karo, phir usi row par click karke dekho ke sahi IP ki details khulti hain. Do screens hon to window doosri screen par le jao. Windows ka scale 100% karna zaroori nahi.

Ab bhi blur ho to Settings > System > Display mein recommended resolution dekho. Agar build\NetWatch.exe ki Properties > Compatibility > Change high DPI settings mein system scaling override laga hai to usay hata kar dobara run karo. Purani v2.0 window nazar aaye to sahi folder se `netwatch.cmd gui` chalao.

| Key | Kaam |
| --- | --- |
| T | Theme badlo |
| D / L | Guided demo / Live monitor |
| Space | Demo ka agla step ya live pause aur resume |
| 1 / 2 | ARP table / Event history |
| Left / Right | Pichla ya agla page |
| V | Live mode mein trusted gateway MAC compare karo |
| E | CSV report save karo |
| R | Demo restart ya live baseline reset |
| F1 / F9 | Help / offline detector checks |

## 4. Instructor ke saamne demo

1. **F9** se detector ke 8 checks dikhao. **D** se demo shuru karo. Pehle step mein 6 simulated entries hain aur koi flag nahi.
2. **Space** dabao. Gateway ka MAC badalta hai. Dobara **Space** dabao. Ab 2 rows flag hoti hain.
3. **Gateway changed** row par click karo. Baseline ka aakhri hissa 80:01 hai. Ab 6E:19 hai, jo 192.0.2.23 ke MAC se milta hai.
4. Dialog band karo aur **Space** do baar aur dabao. **2** se history kholo. Abhi 0 flags hain, lekin 7 events mein pehle ke changes aur recoveries dikhte hain.
5. **E** se demo CSV save karo. **L** se live mode par wapas aao. Real IP aur MAC wali report ko private rakho.

**Viva mein samjhao** ke ARP local IPv4 address ko MAC se milata hai. NetWatch har do second baad Windows ki local table parhta hai. Adapter aur IP dono ko key bana kar pehle dekha hua MAC compare karta hai. Agar pehli reading hi ghalat ho to admin ke record se gateway ka LAN MAC verify karo. Router change ya failover bhi alert de sakta hai. Sirf is alert se MITM prove nahi hota. App packets modify ya block nahi karti.

## 5. GitHub par source update karna

Apni existing repository mein ye check karo. Dobara git init karne ki zaroorat nahi.

~~~bat
git status --short
git remote -v
git branch --show-current
~~~

Agar origin maujood nahi hai to sirf aik dafa ye command chalao.

~~~bat
git remote add origin https://github.com/NomanCyberSpace/NetWatch-ASM.git
~~~

Origin ka URL verify karo. Neeche wali push command **main** branch ke liye hai. Agar branch ka naam alag hai to usi naam ko use karo.

~~~bat
git add .gitignore .gitattributes .github/workflows/windows.yml build.sh
git add NetWatch.asm netwatch.cmd README.md tests/check_pe.py
git add docs/START-HERE.md docs/demo.svg docs/dark.svg
git diff --cached --name-only
~~~

List mein .tools, build, ZIP, .exe ya personal reports nahi hone chahiye. Sahi files hon to commit aur push karo.

~~~bat
git commit -m "Update NetWatch v3 dashboard, DPI scaling and guides"
git push -u origin main
~~~

Agar remote par pehle se changes hon aur push reject ho to force push mat karo. Pehle `git fetch origin` aur `git log --oneline --graph --all -10` se dono histories dekho.

## 6. Fresh clone ka test

Push ke baad kisi naye, khali folder se chalao.

~~~bat
git clone https://github.com/NomanCyberSpace/NetWatch-ASM.git
cd NetWatch-ASM
netwatch.cmd test
netwatch.cmd gui
~~~

Live terminal ke liye GUI band karke `netwatch.cmd watch` chalao. Ctrl+C se roko. Sirf apne ya authorized network par live mode use karo.
