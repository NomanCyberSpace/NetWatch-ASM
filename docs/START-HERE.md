# NetWatch-ASM  /  CMD aur GitHub

## Sab se pehle

ZIP extract karo. Jis folder mein **NetWatch.asm** aur **netwatch.cmd** dono hain us ka address bar select karo, cmd likho aur Enter dabao. Pehli baar internet on rakho. Compiler download hone mein waqt lag sakta hai.

~~~bat
netwatch.cmd test
netwatch.cmd demo
netwatch.cmd gui
~~~

GUI khul jaye to **Guided demo** select karo. Third step pe red gateway row click karo. Neeche wali peer ki MAC se compare karo. Presentation se pehle isi laptop par F9, live refresh aur CSV export bhi check karo.

## GitHub par upload

GitHub par **NetWatch-ASM** ke naam se khali repository banao. Website se README ya license add karna zaroori nahi. Git installed hona chahiye. Neeche YOUR_USERNAME ki jagah apna GitHub username likho. Ye commands extracted project folder ke andar chalao.

~~~bat
git init -b main
git add .
git status --short
git commit -m "Add NetWatch-ASM IPv4 monitor and offline tests"
git remote add origin https://github.com/YOUR_USERNAME/NetWatch-ASM.git
git push -u origin main
~~~

Commit se pehle status mein NetWatch.asm, netwatch.cmd, README aur tests dekh lo. Build folder, downloaded compiler aur real network reports commit nahi karne. Agar pehli baar Git identity maange to Git mein apna display name aur GitHub account ka email set karo. GitHub login apne browser ya Git Credential Manager se complete karo. Code mein token mat likho.

## Doosre laptop par clone

CMD mein kisi naye folder ke andar ye commands chalao. Agar repo private hai to doosre laptop par bhi access zaroori hai.

~~~bat
git clone https://github.com/YOUR_USERNAME/NetWatch-ASM.git
cd NetWatch-ASM
netwatch.cmd test
netwatch.cmd gui
~~~

Sirf terminal mein live changes dekhne hain to GUI band karke ye command chalao.

~~~bat
netwatch.cmd watch
~~~

Ctrl+C se monitoring band hoti hai. Har command process dobara start karti hai. Pehle se khuli GUI ke saath doosra terminal use karna ho to build\NetWatch.exe watch chalao. Dono sessions ke baselines alag honge.

## Viva ke liye

**Assembly ka asal kaam kahan hai?** NetWatch.asm mein evaluate label search karo. RSI raw neighbor row ka address rakhta hai. Offset 4 par length check hoti hai. Offset 8 se aath bytes load hotay hain aur do shifts se sirf chhay MAC bytes bachti hain.

**Do hash tables kyun?** Pehli table interface aur IP ke zariye purana MAC dhoondti hai. Doosri table isi scan mein check karti hai ke aik adapter par do IP addresses ka MAC same to nahi.

**Red alert se MITM confirm hota hai?** Nahi. Hamein gateway ki mapping mein farq mila hai. Router replacement ya failover bhi wajah ho sakta hai. Trusted admin record se MAC verify karna zaroori hai.

**Agar pehli reading hi ghalat ho?** Live mode mein jab aik gateway visible ho to Verify gateway se trusted MAC enter karo. CMD mein check command bhi ye muqabla karti hai.

**Akhri step par zero flags aur saat events kyun?** Flags sirf abhi ki state hain. History mein pehle ki tabdeeliyan aur recoveries bhi hoti hain. Isi liye incident ki report current table clear hone ke baad bhi ban sakti hai.
