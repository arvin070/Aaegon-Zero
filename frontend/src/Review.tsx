import { post } from "./api";
import { usePoll } from "./hooks";
import { useSession } from "./session";
import type { Feedback } from "./types";
import { Button, Loaded, useReason } from "./ui";

const VERDICTS = {
  confirmed: "Reviewed as a real threat.",
  false_positive: "Reviewed as a false positive.",
  conflict: "Reviewers disagree. This is kept out of training.",
};

/** Let analysts say whether an alert or incident was real. This affects training. */
export function Review({ subject, id }: { subject: Feedback["subject"]; id: string }) {
  const { can } = useSession();
  const feedback = usePoll<Feedback[]>("/learning/feedback", 60);
  const [ask, dialog] = useReason();

  function review(verdict: "confirmed" | "false_positive", confirm: string) {
    ask({
      title: confirm,
      details: (
        <p>
          Your review affects which activity is used for training. You can change it
          later by reviewing this again.
        </p>
      ),
      confirm,
      run: async (note) => {
        await post("/learning/feedback", { subject, subject_id: id, verdict, note });
        feedback.refresh();
      },
    });
  }

  return (
    <>
      <Loaded state={feedback}>
        {(items) => {
          const found = items.find(
            (item) => item.subject === subject && item.subject_id === id,
          );
          return <p>{found ? VERDICTS[found.verdict] : "Not reviewed yet."}</p>;
        }}
      </Loaded>
      {can("analyze") && (
        <div className="actions">
          <Button onClick={() => review("confirmed", "Confirm threat")}>
            Confirm threat
          </Button>
          <Button onClick={() => review("false_positive", "Mark as false positive")}>
            Mark as false positive
          </Button>
        </div>
      )}
      {dialog}
    </>
  );
}
