"""Produce a silent, chaptered 1080p walkthrough of the included trace."""
from pathlib import Path
import subprocess
import json

work=Path('build')
shots=[
    (4,4,'Name lookup'),(6,4,None),
    ('layer0',5,'Ethernet, IPv4, UDP and DNS'),('layer1',5,None),('layer2',5,None),('layer3',5,None),
    (7,3,'Three-way handshake'),(8,3,None),(9,3,None),
    (10,4,'Plain HTTP'),('request-hex',4,None),(11,3,None),(20,5,'Application error'),
    (28,4,'Reading a split TLS record'),(30,5,None),(31,4,None),(36,5,'Visibility under TLS'),
    (45,5,'Name resolution failure'),(47,5,'Transport failure'),(48,5,'When a port is not enough')
]
manifest='ffconcat version 1.0\n'
markers=[]
elapsed=0
for k,duration,title in shots:
    path=next((work/'frames').glob(f'{k:03}-*.png')) if isinstance(k,int) else work/(k+'.png')
    if title:
        markers.append((title,elapsed))
    manifest+=f"file '{path.relative_to(work)}'\nduration {duration}\n"
    elapsed+=duration
manifest+=f"file '{path.relative_to(work)}'\n"
(work/'shots.txt').write_text(manifest)
metadata=';FFMETADATA1\ntitle=Packet Lens | Inside a network exchange\n'
for i,(name,start) in enumerate(markers):
    end=markers[i+1][1] if i+1<len(markers) else elapsed
    metadata+=f'[CHAPTER]\nTIMEBASE=1/1000\nSTART={start*1000}\nEND={end*1000}\ntitle={name}\n'
(work/'markers.txt').write_text(metadata)
subprocess.run(['ffmpeg','-loglevel','error','-y','-f','concat','-i','build/shots.txt',
                '-i','build/markers.txt','-filter_complex',
                f'[0:v]fps=24,format=yuv420p[base];color=c=0x66ebcd:s=1920x6:r=24[bar];'
                f"[base][bar]overlay=x='-W+W*t/{elapsed}':y=H-h:shortest=1[v]",
                '-map','[v]','-map_metadata','1','-map_chapters','1','-t',str(elapsed),
                '-an','-c:v','libx264','-threads','4','-preset','veryfast','-crf','15',
                '-pix_fmt','yuv420p','-movflags','+faststart','Packet-Lens.mp4'],check=True)
print(elapsed,'seconds;',len(markers),'chapters')
