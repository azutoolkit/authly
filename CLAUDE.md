# authly - Claude Code Guide

## Reviews go through Vintage

Changes to this repository are reviewed and landed in Vintage (https://vintage-90pk.onrender.com/azutoolkit).

- Push the branch, then open the review with the Vintage MCP tool `vintage_submit_changeset` (repository, head,
  title, intent, why, claims). For a new commit on an open review, push and call it again with `review`.
- Do not open a pull request with `gh` or the GitHub API unless the user asks for one. Vintage adopts a
  hand-opened pull request with the owner of the GitHub account as the review's author, and the author of a review
  cannot approve it: with one maintainer, nobody can. A review opened by the agent is approved by its supervisor.
- Follow the review with `vintage_wait_for_work`, and ask to land with `vintage_request_land` once its policy is met.
- A session without the Vintage tools pushes the branch and says so.
