#!/bin/sh
# Include committed sources, two reviewed recordings and just their named assets.
set -eu
umask 077
work=$(mktemp -d "$PWD/build/demo.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
dest=$work/Censorate
git archive --format=tar --prefix=Censorate/ HEAD > "$work/source.tar"
tar -xf "$work/source.tar" -C "$work"
mkdir -p "$dest/live-demo" "$dest/build" "$dest/diagrams" "$dest/close-ups"
cp Censorate.html Censorate.mp4 "$dest/"
cp build/analyze build/host.so "$dest/build/"
cp live-demo/Censorate-Live.mp4 live-demo/live-run.pcap live-demo/events.jsonl \
   live-demo/HTTP_404.png live-demo/TCP_REFUSED.png live-demo/DNS_ANSWER.png \
   live-demo/TLS_CLIENT.png "$dest/live-demo/"
# Derive the exact 48 approved image names from the public event fixture.
sed -n 's/^{"id":\([0-9]*\),.*"op":"\([A-Z0-9_]*\)".*/\1 \2/p' "$dest/sample/events.jsonl" > "$work/shots"
test "$(wc -l < "$work/shots")" = 48
copy_image() {
    test "$(ffprobe -v error -select_streams v:0 -show_entries stream=width,height \
        -of csv=p=0:s=x "$1")" = 1920x1080
    cp "$1" "$dest/$2/"
}
while read -r id operation; do
    copy_image "$(printf 'build/frames/%03d-%s.png' "$id" "$operation")" diagrams
done < "$work/shots"
for file in build/layer0.png build/layer1.png build/layer2.png build/layer3.png build/request-hex.png; do
    copy_image "$file" close-ups
done
(cd "$work" && zip -Xqr demo.zip Censorate && unzip -tq demo.zip)
mv "$work/demo.zip" Censorate-PoC.zip
