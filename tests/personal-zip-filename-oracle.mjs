const logins=["","user_1-2.test","a/b\\c\n","é漢😀","x".repeat(49)+"😀","x".repeat(51),"😀".repeat(26)];
const platforms=["macos-arm64","macos-x64","windows-x64","windows-arm64"];
process.stdout.write(JSON.stringify(logins.flatMap(login=>platforms.map(platform=>({login,platform,
 filename:"Bez-"+login.replace(/[^a-zA-Z0-9_.-]/g,"_").slice(0,50)+"-"+platform+".zip"}))),null,2)+"\n");
