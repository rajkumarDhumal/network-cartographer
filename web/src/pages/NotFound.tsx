import { Link } from 'react-router-dom';

export function NotFound() {
  return (
    <section className="page">
      <h1>Not found</h1>
      <p>
        That page does not exist. <Link to="/">Back to the dashboard</Link>.
      </p>
    </section>
  );
}
