(() => {
  'use strict';
  const form = document.getElementById('login-form');
  const error = document.getElementById('login-error');
  const submit = document.getElementById('login-submit');
  const showError = message => {
    error.textContent = message;
    error.classList.add('show');
  };
  form.addEventListener('submit', async evt => {
    evt.preventDefault();
    error.classList.remove('show');
    submit.disabled = true;
    submit.textContent = '正在验证…';
    try {
      const response = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          username: document.getElementById('username').value,
          password: document.getElementById('password').value,
        }),
      });
      let data = null;
      try { data = await response.json(); } catch (e) { data = null; }
      if (!response.ok) throw new Error((data && data.message) || '登录失败，请重试');
      location.href = '/';
    } catch (err) {
      showError(err.message || '登录失败，请重试');
      submit.disabled = false;
      submit.textContent = '进入观测台';
      document.getElementById('password').select();
    }
  });
  document.querySelectorAll('#username, #password').forEach(input => {
    input.addEventListener('input', () => error.classList.remove('show'));
  });
})();
