# ChunkCrate (v1.3)

<p align="center">
  <img src="assets/images/chunkcrate_gif.gif" alt="ChunkCrate - Multi-User PHP Web File Manager & Chunked Uploader" width="100%" onerror="this.src='https://raw.githubusercontent.com/gaupalawes/chunkcrate/main/assets/images/chunkcrate_gif.gif'"/>
</p>

Self-hosted, multi-user PHP web file manager with 2 MB client-side chunked uploads. Engineered to bypass shared hosting upload limits (`upload_max_filesize`, `post_max_size`, `max_execution_time`) and run cleanly behind ModSecurity and Imunify360 WAFs with zero external CDN dependencies.

## Features

- **Multi-User Accounts & Isolated Workspaces**
  - Users can sign up from the login screen to create a profile and receive an isolated personal directory (`storage/<username>/`).
  - Case-insensitive username uniqueness prevents duplicate accounts or folder collisions.
  - Standard users can only view and manage files inside their own folder.
  - Administrators see all user folders inside `storage/`, can browse/modify any user's files, create/disable/delete users, reset passwords, and toggle public sign-ups.
- **2 MB Chunked Uploader with Exponential Retry**
  - Slices large files in the browser via `File.slice()` and streams 2 MB chunks to disk (`fopen`/`stream_copy_to_stream`).
  - Retries failed chunks up to 3 times (`1s`, `2s`, `4s`) with live speed and ETA metrics.
- **Complete File Operations**
  - In-browser code and text editor (`Ctrl+S` / `Cmd+S` save).
  - Media preview for images, video, audio, and PDFs.
  - Zip compression and extraction (Zip Slip protected).
  - File permissions (`chmod`), rename, duplicate, multi-select batch zip/delete, and 64 KB streamed downloads.
  - Automatically hides internal protection files (`.fm_auth.json`, `.fm_tmp`, `.htaccess`, root `index.html`) from the file list.
- **Zero External CDNs**
  - Pure PHP backend (`PHP 7.4–8.3+`), inline SVG icons, self-hosted GSAP motion (`assets/js/gsap.min.js`), and local favicons/manifest.

## Project Structure

```text
chunkcrate/
├── index.php           # Application backend, API, and UI
├── manifest.json       # Web app manifest
├── sw.js               # Service worker for static asset caching
├── .htaccess           # Apache MIME & cache headers
├── assets/
│   ├── icons/          # Favicons and app icons
│   ├── images/         # README demonstration GIF
│   └── js/gsap.min.js  # Self-hosted GSAP 3
└── storage/            # Created automatically at runtime (gitignored)
```

## Quick Start

1. Upload the repository files to your web root (PHP 7.4–8.3+ with `session`, `json`, `mbstring`, `fileinfo`, and optional `zip`).
2. Ensure the directory is writable by PHP (`chmod 755`).
3. Open the URL in your browser and sign in with the default administrator account:
   - **Username:** `admin`
   - **Password:** `admin123`
4. Open **Account** in the top bar to change the administrator password immediately.

## Security Notes

- **Canonical Path Containment**: `realpath()` resolves every request and verifies strict prefix containment inside the active user's root directory (`storage/` for admins, `storage/<username>/` for standard users).
- **Isolated Chunk Quarantine**: Temporary upload chunks are stored in `storage/.fm_tmp/<user>_<upload_id>/` with an Apache `.htaccess` (`Deny from all`, `php_flag engine off`).
- **CSRF & Session Protection**: Mutating requests require a session-bound `X-CSRF-Token` / `csrf_token`, sessions regenerate on sign-in/sign-up, and passwords are hashed with bcrypt in `storage/.fm_auth.json` (`0600`).

## License

MIT — see [LICENSE](LICENSE).
