// Recorded close-ups. These captions are specific to the included lab trace.
async function closeup(index){
  const caption=[
    ['Ethernet', 'The first 14 bytes identify the two network interfaces and indicate that an IPv4 packet follows.'],
    ['IPv4', 'Bytes 14–33 carry the IP header. The reply travels from 192.0.2.20 to 192.0.2.10.'],
    ['UDP', 'Bytes 34–41 identify the ports. The resolver replies from port 53 to the client’s temporary port.'],
    ['DNS', 'Bytes 42–91 contain the DNS message. Transaction ID 101 ties this answer to the question in packet 4.']
  ][index];
  choose(first('DNS_ANSWER').id);selected=index;draw();
  const text=document.querySelectorAll('#screen > text');
  text[3].textContent=caption[0]+'  /  '+current.layers[index].n+' bytes';
  text[4].textContent=caption[1];
  document.querySelectorAll('#screen g[data-action=layer]').forEach(el=>{
    if(Number(el.dataset.i)!==index)el.setAttribute('opacity',el.querySelector('g[opacity]')?1:.45);
  });
  return raster();
}
