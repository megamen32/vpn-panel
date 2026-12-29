i=0
for d in "$@"; do
  [ -n "$d" ] || continue
  (
    nslookup "$d" 8.8.8.8 2>/dev/null \
      | grep -oE "Address: [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$" \
      | grep -oE "[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$" \
      | while IFS= read -r ip; do echo "$d $ip"; done
  ) < /dev/null &
  i=$((i + 1))
  if [ $((i % 12)) -eq 0 ]; then wait; fi
done
wait
