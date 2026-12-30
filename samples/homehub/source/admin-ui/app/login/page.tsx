export default function Login() {
  return (
    <main>
      <h1>Sign in</h1>
      <form method="post" action="http://homehub.local:8444/login">
        <input name="user" autoComplete="username" />
        <input name="password" type="password" autoComplete="current-password" />
        <button>Sign in</button>
      </form>
    </main>
  );
}
