awk ' {
src=""                     
dpt=""
for(i=1;i<=NF;i++){
if($i ~ /^SRC=/){
split($i,a,"=")            
src=a[2]}                  
if($i ~ /^DPT=/){
split($i,b,"=")            
dpt=b[2]}}
if(src!="" && dpt!="")
combo[src,dpt]=1}
END{
for(x in combo){
split(x,a,SUBSEP)          
src=a[1]                   
count[src]++}
for(src in count)
print count[src],src
} ' logs/firewall_log.log | sort -nr 


                                                                                                                   
awk ' {
src=""
dpt=""
for(i=1;i<=NF;i++){
if($i ~ /^SRC=/){
split($i,a,"=")
src=a[2]}
if($i ~ /^DPT=/){
split($i,b,"=")
dpt=b[2]}}
if(src!="" && dpt!="")
combo[src,dpt]=1}
END{
for(x in combo){
split(x,a,SUBSEP)
src=a[1]
count[src]++}
for(src in count)
print count[src],src
} ' logs/firewall_log.log | sort -nr | head -4 | awk '{print $2}' > analysis/outputs/portScan_src.txt


                                                                                                                   
while read -r ip;do
echo "[Port_Scan] $ip"
grep "$ip" logs/firewall_log.log | awk ' {
timestamp=""
action=""
dpt=""
status=""                  
timestamp=$1" "$2" "$3
for(i=1;i<=NF;i++){
if($i ~ /^\[UFW/){
gsub(/\]/,"",$(i+1))                   
action=$(i+1)}
if($i ~ /^DPT/){
split($i,a,"=")            
dpt=a[2]
status=$(i+1)}}            
if(action!="" && dpt!="")
print timestamp,action,dpt,status
} '   
done < analysis/outputs/portScan_src.txt



awk ' {
src=""
dpt=""
for(i=1;i<=NF;i++){
if($i ~ /^SRC=/){
split($i,a,"=")
src=a[2]}
if($i ~ /^DPT=/){
split($i,b,"=")
dpt=b[2]}} 
if(src!="" && dpt!="")
print src,dpt
} ' logs/firewall_log.log | sort | uniq -c | sort -nr


                                                                                                                   
awk ' {
src=""
dpt=""
for(i=1;i<=NF;i++){
if($i ~ /^SRC=/){
split($i,a,"=")
src=a[2]}
if($i ~ /^DPT=/){
split($i,b,"=")
dpt=b[2]}}
if(src!="" && dpt!="")
print src,dpt
} ' logs/firewall_log.log | sort | uniq -c | sort -nr | head -6 | awk '{print $2}' > analysis/outputs/RConAttempts_src.txt


                                                                                                                   
while read -r ip;do
echo "[RepeatedConAttempts] $ip"
grep "$ip" logs/firewall_log.log | awk ' {
timestamp=""
action=""
dpt=""
status=""                  
timestamp=$1" "$2" "$3
for(i=1;i<=NF;i++){
if($i ~ /^\[UFW/){
gsub(/\]/,"",$(i+1))                   
action=$(i+1)}
if($i ~ /^DPT=/){
split($i,a,"=")            
dpt=a[2]
status=$(i+1)}}            
if(action!="" && dpt!="")
print timestamp,action,dpt,status
 } ' 
done < analysis/outputs/RConAttempts_src.tx



grep "ALLOW" logs/firewall_log.log | awk ' {
timestamp=""
src=""                     
dpt=""
status=""                  
timestamp=$1" "$2" "$3
for(i=1;i<=NF;i++){
if($i ~ /^SRC=/){
split($i,a,"=")            
src=a[2]}                  
if($i ~ /^DPT=/){
split($i,b,"=")            
dpt=b[2]
status=$(i+1)}}            
if(src!="" && dpt!="")
print timestamp,src,dpt,status
 } '
