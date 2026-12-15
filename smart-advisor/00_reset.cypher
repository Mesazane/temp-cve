// wipes ONLY smart-advisor nodes, the CVE graph (and ../advisor) stay untouched
// (own labels on purpose, ../advisor uses :Asset :Rule :Finding :Stage)
MATCH (n)
WHERE n:DockerHost OR n:HostIface OR n:DockerNet OR n:ComposeStack OR n:Component
   OR n:ImageRule OR n:SmartRule OR n:SmartStage OR n:SmartFinding
DETACH DELETE n;
