const times=["2026-01-01","2026-01-01T00:00:00Z","2026-01-01T00:00:00.1Z","2026-01-01T00:00:00.123456Z",
"2024-02-29T12:34:56.789+03:00","2026-01-01T00:00:00-03:30","1969-12-31T23:59:59.999Z","2000-02-29T00:00Z",
"2026-01-01T01:02:03+0300","not-date","2026-13-01","2026-01-01T99:00:00Z"];
const urls=["https://example.test","https://bücher.example/a","http://example.test","not-url","https://"];
process.stdout.write(JSON.stringify({times:times.map(input=>({input,result:Number.isFinite(Date.parse(input))?Date.parse(input):null})),
urls:urls.map(input=>{let result=false;try{result=new URL(input).protocol==="https:";}catch{}return{input,result};})},null,2)+"\n");
