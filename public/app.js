// Browser side of the lab: sends JSON and shows the server's answer.
const out = document.getElementById('out');

async function call(method, url, body) {
  const options = { method, headers: {} };
  if (body) {
    options.headers['content-type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  const res = await fetch(url, options);
  const text = await res.text();
  out.textContent = `${res.status} ${res.statusText}\n${text || '(empty body)'}`;
}

function fields(form) {
  return Object.fromEntries(new FormData(form).entries());
}

document.getElementById('register').addEventListener('submit', (e) => {
  e.preventDefault();
  call('POST', '/api/register', fields(e.target));
});
document.getElementById('login').addEventListener('submit', (e) => {
  e.preventDefault();
  call('POST', '/api/login', fields(e.target));
});
document.getElementById('me').addEventListener('click', () => call('GET', '/api/me'));
document.getElementById('logout').addEventListener('click', () => call('POST', '/api/logout'));
