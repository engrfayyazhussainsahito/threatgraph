import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, type Lesson } from "../api";

export default function LessonPage() {
  const { slug = "" } = useParams();
  const [lesson, setLesson] = useState<Lesson | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.lesson(slug).then(setLesson).catch((e: Error) => setError(e.message));
  }, [slug]);

  if (error) return <p role="alert" className="text-red-700 dark:text-red-300">{error}</p>;
  if (!lesson) return <p className="text-slate-500">Loading…</p>;
  return (
    <article className="max-w-3xl space-y-4">
      <Link to="/learn" className="text-sm underline">
        Learning Center
      </Link>
      <h1 className="text-xl font-semibold">{lesson.title}</h1>
      <p className="text-slate-600 dark:text-slate-400">{lesson.summary}</p>
      {lesson.body.map((p, i) => (
        <p key={i}>{p}</p>
      ))}
      <section>
        <h2 className="font-medium">Key points</h2>
        <ul className="list-disc pl-5 text-sm">
          {lesson.key_points.map((k) => (
            <li key={k}>{k}</li>
          ))}
        </ul>
      </section>
      {lesson.common_mistakes.length > 0 && (
        <section>
          <h2 className="font-medium">Common mistakes</h2>
          <ul className="list-disc pl-5 text-sm">
            {lesson.common_mistakes.map((k) => (
              <li key={k}>{k}</li>
            ))}
          </ul>
        </section>
      )}
      <p>
        <Link className="underline" to={`/learn/labs/${lesson.lab}`}>
          Practice this in Lab {String(lesson.lab).padStart(2, "0")}
        </Link>
      </p>
    </article>
  );
}
