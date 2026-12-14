const $ = id => document.getElementById(id);
const lines = [];
function log(message) {
  lines.push(message);
  if (lines.length > 100) lines.shift();
  $('log').textContent = lines.join('\n');
}
let socket;
function state(text, active) {
  $('status').textContent = text;
  $('connect').disabled = active;
  $('disconnect').disabled = !active;
}
$('connect').onclick = () => {
  if (socket || !$('ticket').value) return;
  let ticket = $('ticket').value;
  let connection;
  try {
    const url = new URL($('endpoint').value);
    if (!['ws:', 'wss:'].includes(url.protocol) || url.username || url.password || url.hash) throw new Error();
    connection = new WebSocket(url);
  } catch { ticket = ''; log('Invalid endpoint or connection parameters.'); return; }
  $('ticket').value = '';
  socket = connection;
  state('Connecting', true);
  let ready = false;
  const timer = setTimeout(() => { if (!ready) connection.close(); }, 10000);
  connection.onopen = () => {
    const token = ticket;
    ticket = '';
    connection.onopen = null;
    if (socket !== connection || !token) return;
    connection.send(JSON.stringify({type: 'hello', protocol_version: 1, ticket: token}));
  };
  connection.onmessage = ({data}) => {
    if (socket !== connection) return;
    try {
      const m = JSON.parse(data);
      if (!ready) {
        if (m.type !== 'ready' || m.protocol_version !== 1 || typeof m.session_id !== 'string' || !m.session_id) throw new Error();
        ready = true; clearTimeout(timer); state('Ready', true); log(`Ready: ${m.session_id}`); return;
      }
      if (m.type !== 'event' || typeof m.delivery_id !== 'string' || !m.delivery_id || typeof m.ack_required !== 'boolean' || !m.event || typeof m.event.id !== 'string' || !m.event.id || typeof m.event.type !== 'string' || !m.event.type) throw new Error();
      // Replace display with successful application processing before ACK.
      log(JSON.stringify(m.event));
      if (m.ack_required) connection.send(JSON.stringify({type:'ack',delivery_id:m.delivery_id,event_id:m.event.id}));
    } catch { log('Invalid message or processing failure.'); connection.close(4000, 'Invalid message'); }
  };
  connection.onerror = () => { if (socket === connection) log('Connection failed.'); };
  connection.onclose = ({code}) => {
    ticket = '';
    connection.onopen = null;
    clearTimeout(timer);
    if (socket !== connection) return;
    socket = undefined; state('Disconnected', false); log(`Closed (${code}); mint a new ticket to reconnect.`);
  };
};
$('disconnect').onclick = () => { if (socket) socket.close(); };
