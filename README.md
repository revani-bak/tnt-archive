# tnt.etf.rs archive

1. Create a public GitHub repo and upload these files (keep the `.github` folder).
2. Settings → Pages → Source: **GitHub Actions**.
3. Settings → Secrets and variables → Actions → New secret named `PASSWORDS`, as JSON. Never put passwords in a file.

       {"~oe3de/private/": "username:password", "~peja/exams/": "username:password"}

4. Actions → Update archive → **Run workflow**. Enter `all`, `main`, or one course name.

Fetched files are kept in one `data-<course>` branch per site; protected files are stored encrypted.
To remove a course, delete it from `sites.txt` and delete its branch.
