# Only ordinary catch-alls change. AI and Telegram still reference the original
# groups, while speed and health probes reuse the private, leaf-pinned inbounds.
def ordinary_lanes:
  ["lan-world-http","wan-world-http","lan-us-http","wan-us-http",
   "lan-fi-http","wan-fi-http","lan-de-http","wan-de-http"];
def ordinary_rule:
  (.inbound // []) as $in
  | ($in | type) == "array" and ($in | length) == 1 and (ordinary_lanes | index($in[0])) != null
      and (keys - ["action","inbound","outbound"] | length) == 0;
. as $config
| ([.route.final, (.route.rules[] | select(ordinary_rule) | .outbound)] | unique) as $wanted
| [.outbounds[]
   | select(.type == "urltest" and (.tag as $tag | $wanted | index($tag)) != null)
   | select((.tag | test("^[A-Za-z0-9_.-]+$")))
   | select((.outbounds | length) > 1)
   | select(all(.outbounds[]; . as $leaf | any($config.route.rules[];
        .outbound == $leaf and (.inbound | type) == "array" and (.inbound | length) == 1
        and (.inbound[0] | startswith("openai-us-probe-")))))
   | {key:.tag,value:{type:"selector",tag:("home-speed-" + .tag),
          outbounds:.outbounds,default:.outbounds[0],interrupt_exist_connections:false}}]
| from_entries as $groups
| $config
| if any(.outbounds[]; .tag | startswith("home-speed-")) then
    error("reserved home speed selector tag")
  else
    .outbounds += [$groups[]]
    | if .route.final != null then .route.final |= (($groups[.] | .tag) // .) else . end
    | .route.rules |= map(if ordinary_rule then .outbound |= (($groups[. // ""] | .tag) // .) else . end)
  end
