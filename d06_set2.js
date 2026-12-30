const CHALLENGES_D06_SET2 = [
  {
    id: "d06_08",
    day: 6,
    order: 8,
    title: "Profile Avatar Upload",
    language: "python",
    difficulty: 1,
    category: "file-upload",
    code: `from flask import Flask, request, jsonify
import os

app = Flask(__name__)
UPLOAD_DIR = '/var/www/static/avatars'

@app.route('/api/avatar/upload', methods=['POST'])
@login_required
def upload_avatar():
    file = request.files.get('avatar')
    if not file:
        return jsonify({"error": "No file provided"}), 400

    # Check file extension
    allowed = ['.jpg', '.jpeg', '.png', '.gif']
    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in allowed:
        return jsonify({"error": "Invalid file type"}), 400

    filename = f"avatar_{g.current_user.id}{ext}"
    filepath = os.path.join(UPLOAD_DIR, filename)
    file.save(filepath)

    return jsonify({"url": f"/static/avatars/{filename}"})`,
    vulnerableLine: 22,
    options: [
      { text: "Unrestricted file upload — extension check only, no content validation; serves from static directory", correct: true },
      { text: "Path Traversal via the filename", correct: false },
      { text: "Denial of Service — no file size limit", correct: false },
      { text: "No vulnerability — extension allowlist is sufficient", correct: false }
    ],
    explanation: "The extension check can be bypassed with a file like shell.php.jpg if the web server processes PHP, or by uploading a valid .gif with embedded JavaScript (polyglot file) that executes when served with an incorrect MIME type. More critically, only the extension is checked — the file content is not validated. A file named exploit.jpg containing PHP code will be saved and served from a static directory.",
    inputTrace: "request.files['avatar'] -> extension check (bypassable) -> file.save() to static directory -> served directly by web server",
    trap: "The extension allowlist looks like proper validation. But checking the extension alone is insufficient — the file content determines what it actually is. Web servers may execute files based on content type or additional extensions. The static serving directory makes the uploaded file directly accessible.",
    fix: `from PIL import Image
import uuid

@app.route('/api/avatar/upload', methods=['POST'])
@login_required
def upload_avatar():
    file = request.files.get('avatar')
    if not file:
        return jsonify({"error": "No file provided"}), 400

    # Validate content is actually an image
    try:
        img = Image.open(file.stream)
        img.verify()
        file.stream.seek(0)
    except Exception:
        return jsonify({"error": "Invalid image file"}), 400

    # Limit file size (2MB)
    file.stream.seek(0, 2)
    if file.stream.tell() > 2 * 1024 * 1024:
        return jsonify({"error": "File too large"}), 400
    file.stream.seek(0)

    # Generate safe filename
    ext = Image.open(file.stream).format.lower()
    file.stream.seek(0)
    if ext not in ('jpeg', 'png', 'gif'):
        return jsonify({"error": "Invalid image format"}), 400

    filename = f"avatar_{uuid.uuid4().hex}.{ext}"
    filepath = os.path.join(UPLOAD_DIR, filename)
    file.save(filepath)

    return jsonify({"url": f"/static/avatars/{filename}"})`,
    filename: "avatar_upload",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Medium — upload a polyglot or malicious file with an allowed extension. If the server processes the content, RCE. <strong>Business impact:</strong> Remote code execution, web shell deployment, server takeover via uploaded malicious content in a publicly accessible directory.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Upload a PHP file renamed to .jpg and verify the server doesn't execute it. Upload a file with EXIF-embedded scripts and verify they don't execute.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Validate file content (magic bytes/image parsing), not just extensions. Store uploads outside the web root or in object storage. Set Content-Disposition: attachment and correct Content-Type. Strip EXIF metadata.</div>`,
  },

  {
    id: "d06_09",
    day: 6,
    order: 9,
    title: "ZIP Archive Extractor",
    language: "ruby",
    difficulty: 2,
    category: "file-upload",
    code: `class UploadsController < ApplicationController
  before_action :authenticate_user!

  def extract
    zipfile = params[:file]
    extract_dir = Rails.root.join('tmp', 'extracts', current_user.id.to_s)
    FileUtils.mkdir_p(extract_dir)

    Zip::File.open(zipfile.tempfile.path) do |zip|
      zip.each do |entry|
        dest_path = File.join(extract_dir, entry.name)
        FileUtils.mkdir_p(File.dirname(dest_path))
        entry.extract(dest_path)
      end
    end

    files = Dir.glob(File.join(extract_dir, '**', '*'))
      .select { |f| File.file?(f) }
      .map { |f| f.sub(extract_dir.to_s + '/', '') }

    render json: { extracted: files }
  end
end`,
    vulnerableLine: 10,
    options: [
      { text: "Zip Slip — archive entries with ../ paths write files outside the extract directory", correct: true },
      { text: "Path Traversal in the user ID directory", correct: false },
      { text: "Denial of Service via zip bomb", correct: false },
      { text: "No vulnerability — files are extracted to a user-specific directory", correct: false }
    ],
    explanation: "The entry.name from the ZIP archive is used directly in File.join to construct the destination path. A malicious ZIP can contain entries like ../../../../../../etc/cron.d/backdoor which, when joined with the extract directory, writes to arbitrary filesystem locations. This is the classic Zip Slip vulnerability.",
    inputTrace: "ZIP file -> entry.name (e.g. '../../../etc/cron.d/evil') -> File.join(extract_dir, entry.name) -> entry.extract(dest_path) writes outside extract_dir",
    trap: "The developer created a user-specific extract directory, which shows security awareness. But the path traversal happens within the ZIP entry names, not the extract directory itself. File.join with ../ components resolves to paths outside the base directory.",
    fix: `def extract
  zipfile = params[:file]
  extract_dir = Rails.root.join('tmp', 'extracts', current_user.id.to_s)
  FileUtils.mkdir_p(extract_dir)

  Zip::File.open(zipfile.tempfile.path) do |zip|
    zip.each do |entry|
      dest_path = File.join(extract_dir, entry.name)
      # Verify the resolved path is within the extract directory
      real_dest = File.expand_path(dest_path)
      unless real_dest.start_with?(extract_dir.to_s + '/')
        raise SecurityError, "Zip entry escapes extract directory: #{entry.name}"
      end
      FileUtils.mkdir_p(File.dirname(real_dest))
      entry.extract(real_dest)
    end
  end

  files = Dir.glob(File.join(extract_dir, '**', '*'))
    .select { |f| File.file?(f) }
    .map { |f| f.sub(extract_dir.to_s + '/', '') }

  render json: { extracted: files }
end`,
    filename: "uploads_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Easy — craft a ZIP with path-traversal entries using standard tools (e.g., python-zipfile). <strong>Business impact:</strong> Arbitrary file write on the server: overwrite application code, cron jobs, SSH keys, or configuration files for RCE.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Upload a ZIP containing an entry named ../../../tmp/zipslip_test and verify the file is not created at /tmp/zipslip_test.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Always resolve the full path with File.expand_path and verify it starts with the target directory. Use libraries with built-in Zip Slip protection. SAST rules should flag ZIP extraction without path validation.</div>`,
  },

  {
    id: "d06_10",
    day: 6,
    order: 10,
    title: "File Download Service",
    language: "javascript",
    difficulty: 1,
    category: "path-traversal",
    code: `const express = require('express');
const path = require('path');
const fs = require('fs');
const router = express.Router();

const DOCS_DIR = '/var/www/app/documents';

router.get('/api/documents/download', authenticate, (req, res) => {
  const filename = req.query.file;

  if (!filename) {
    return res.status(400).json({ error: 'Filename required' });
  }

  const filePath = path.join(DOCS_DIR, filename);

  if (!fs.existsSync(filePath)) {
    return res.status(404).json({ error: 'File not found' });
  }

  res.download(filePath);
});

module.exports = router;`,
    vulnerableLine: 14,
    options: [
      { text: "Path Traversal — filename parameter allows ../ to read arbitrary files", correct: true },
      { text: "Information Disclosure via file existence check", correct: false },
      { text: "Missing file type validation", correct: false },
      { text: "No vulnerability — path.join resolves relative paths safely", correct: false }
    ],
    explanation: "The filename query parameter is joined with the documents directory, but path.join does NOT prevent directory traversal. A request like /api/documents/download?file=../../../etc/passwd resolves to /etc/passwd. path.join simply concatenates paths — it doesn't sandbox them. The attacker can read any file the application process has access to.",
    inputTrace: "req.query.file (e.g. '../../../etc/passwd') -> path.join(DOCS_DIR, filename) -> fs.existsSync + res.download — arbitrary file read",
    trap: "path.join looks like it should handle path safety — it's a path utility function. But path.join('/var/www/docs', '../../../etc/passwd') returns '/etc/passwd'. The function is for path construction, not security. The existence check before download adds to the false sense of safety.",
    fix: `router.get('/api/documents/download', authenticate, (req, res) => {
  const filename = req.query.file;

  if (!filename) {
    return res.status(400).json({ error: 'Filename required' });
  }

  const filePath = path.resolve(DOCS_DIR, filename);

  // Verify the resolved path is within the allowed directory
  if (!filePath.startsWith(DOCS_DIR + path.sep)) {
    return res.status(400).json({ error: 'Invalid filename' });
  }

  if (!fs.existsSync(filePath)) {
    return res.status(404).json({ error: 'File not found' });
  }

  res.download(filePath);
});`,
    filename: "document_download",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — append ../../../etc/passwd to the file parameter. <strong>Business impact:</strong> Read any file on the server: application source code, configuration files with database credentials, private keys, /etc/shadow.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Request ?file=../../../etc/passwd and verify it returns 400, not the file contents.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Resolve the full path with path.resolve() and verify it starts with the base directory + separator. Use a file ID lookup instead of accepting filenames from users. SAST rules should flag path.join with user input.</div>`,
  },

  {
    id: "d06_11",
    day: 6,
    order: 11,
    title: "Document Upload with Type Check",
    language: "python",
    difficulty: 2,
    category: "file-upload",
    code: `from flask import Flask, request, jsonify
import os
import magic

app = Flask(__name__)
UPLOAD_DIR = '/var/www/uploads'

ALLOWED_TYPES = {
    'application/pdf': '.pdf',
    'image/jpeg': '.jpg',
    'image/png': '.png',
    'text/plain': '.txt',
}

@app.route('/api/documents/upload', methods=['POST'])
@login_required
def upload_document():
    file = request.files.get('document')
    if not file:
        return jsonify({"error": "No file"}), 400

    # Check MIME type from file content
    mime = magic.from_buffer(file.read(2048), mime=True)
    file.seek(0)

    if mime not in ALLOWED_TYPES:
        return jsonify({"error": f"Type {mime} not allowed"}), 400

    ext = ALLOWED_TYPES[mime]
    filename = file.filename.rsplit('.', 1)[0] + ext
    filepath = os.path.join(UPLOAD_DIR, filename)
    file.save(filepath)

    return jsonify({"url": f"/uploads/{filename}"})`,
    vulnerableLine: 30,
    options: [
      { text: "Path Traversal via original filename preserved in the saved path", correct: true },
      { text: "MIME type bypass with polyglot files", correct: false },
      { text: "File overwrite via predictable filenames", correct: false },
      { text: "No vulnerability — MIME type validation is comprehensive", correct: false }
    ],
    explanation: "The MIME type check is solid, but the original filename (minus extension) is preserved. If file.filename is '../../../etc/cron.d/backdoor.pdf', then rsplit('.', 1)[0] gives '../../../etc/cron.d/backdoor', the extension is replaced with the MIME-based one, and the file is written to /etc/cron.d/backdoor.pdf via path traversal. The developer focused on content validation but forgot path validation.",
    inputTrace: "file.filename (e.g. '../../../etc/cron.d/evil.pdf') -> rsplit('.', 1)[0] -> + ext -> os.path.join(UPLOAD_DIR, filename) -> file.save() outside UPLOAD_DIR",
    trap: "The MIME type validation using python-magic (content-based, not header-based) is genuinely good security practice. The developer clearly thought about upload security. But they trusted the original filename for the path, which is completely user-controlled in multipart form data.",
    fix: `import uuid

@app.route('/api/documents/upload', methods=['POST'])
@login_required
def upload_document():
    file = request.files.get('document')
    if not file:
        return jsonify({"error": "No file"}), 400

    mime = magic.from_buffer(file.read(2048), mime=True)
    file.seek(0)

    if mime not in ALLOWED_TYPES:
        return jsonify({"error": f"Type {mime} not allowed"}), 400

    ext = ALLOWED_TYPES[mime]
    # Never use the original filename for the path
    safe_name = uuid.uuid4().hex + ext
    filepath = os.path.join(UPLOAD_DIR, safe_name)

    # Double-check the resolved path
    if not os.path.abspath(filepath).startswith(os.path.abspath(UPLOAD_DIR)):
        return jsonify({"error": "Invalid path"}), 400

    file.save(filepath)
    return jsonify({"url": f"/uploads/{safe_name}"})`,
    filename: "document_upload",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Easy — set the filename in the multipart upload to include ../ sequences. The MIME check passes for a real PDF. <strong>Business impact:</strong> Arbitrary file write: overwrite server configuration, deploy web shells, modify application code.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Upload a valid PDF with filename set to ../../../tmp/traversal_test.pdf and verify no file appears at /tmp/traversal_test.pdf.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never use user-supplied filenames for file paths. Generate random filenames (UUID). Store original names in a database if needed for display. Always verify resolved paths are within the upload directory.</div>`,
  },

  {
    id: "d06_12",
    day: 6,
    order: 12,
    title: "Log File Viewer",
    language: "ruby",
    difficulty: 1,
    category: "path-traversal",
    code: `class LogsController < ApplicationController
  before_action :require_admin!

  LOG_DIR = '/var/log/myapp'

  def show
    log_name = params[:name]
    date = params[:date] || Date.today.to_s

    log_file = File.join(LOG_DIR, date, "#{log_name}.log")

    unless File.exist?(log_file)
      return render json: { error: 'Log not found' }, status: :not_found
    end

    lines = params[:lines]&.to_i || 100
    content = File.readlines(log_file).last(lines).join

    render json: { name: log_name, date: date, content: content }
  end
end`,
    vulnerableLine: 10,
    options: [
      { text: "Path Traversal via both log_name and date parameters to read arbitrary files", correct: true },
      { text: "Information Disclosure — returns too many log lines", correct: false },
      { text: "Denial of Service via large lines parameter", correct: false },
      { text: "No vulnerability — admin-only endpoint in a restricted directory", correct: false }
    ],
    explanation: "Both the date and log_name parameters are used to construct the file path without sanitization. An attacker can use date=../../.. and log_name=../../etc/passwd (minus the .log extension by using null bytes or special characters) to read arbitrary files. Even the .log suffix can be circumvented: log_name=../../etc/passwd%00 on some systems.",
    inputTrace: "params[:date] + params[:name] -> File.join(LOG_DIR, date, name + '.log') -> File.readlines -> response body",
    trap: "Admin-only access and a restricted base directory suggest security consciousness. The .log extension appended to the filename seems to prevent reading arbitrary files. But the date parameter has no validation at all, and the .log suffix can sometimes be bypassed or the attacker can target files that happen to end in .log.",
    fix: `def show
  log_name = params[:name]
  date = params[:date] || Date.today.to_s

  # Validate date format and log name
  unless date.match?(/\\A\\d{4}-\\d{2}-\\d{2}\\z/)
    return render json: { error: 'Invalid date format' }, status: :bad_request
  end
  unless log_name.match?(/\\A[a-zA-Z0-9_-]+\\z/)
    return render json: { error: 'Invalid log name' }, status: :bad_request
  end

  log_file = File.join(LOG_DIR, date, "#{log_name}.log")
  real_path = File.realpath(log_file) rescue nil

  unless real_path&.start_with?(LOG_DIR + '/')
    return render json: { error: 'Log not found' }, status: :not_found
  end

  lines = [params[:lines]&.to_i || 100, 1000].min
  content = File.readlines(real_path).last(lines).join

  render json: { name: log_name, date: date, content: content }
end`,
    filename: "logs_controller",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Easy — use date=../../../etc and name=passwd to attempt reads. <strong>Business impact:</strong> Read server files via the admin panel: database credentials, application secrets, SSH keys, other users' data.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Set date=../../.. and name=../../etc/shadow and verify the response is 400 or 404, not file contents.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Validate date format strictly (YYYY-MM-DD regex). Allowlist log names. Resolve the full path and verify it's within the log directory. Never use user input in file paths without validation.</div>`,
  },

  {
    id: "d06_13",
    day: 6,
    order: 13,
    title: "Resume Upload Handler",
    language: "javascript",
    difficulty: 2,
    category: "file-upload",
    code: `const express = require('express');
const multer = require('multer');
const path = require('path');
const router = express.Router();

const storage = multer.diskStorage({
  destination: '/var/www/uploads/resumes',
  filename: (req, file, cb) => {
    const uniqueName = Date.now() + '-' + file.originalname;
    cb(null, uniqueName);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (ext === '.pdf' || ext === '.doc' || ext === '.docx') {
      cb(null, true);
    } else {
      cb(new Error('Only PDF and Word files allowed'));
    }
  }
});

router.post('/api/resumes', authenticate, upload.single('resume'), (req, res) => {
  const resumeUrl = \`/uploads/resumes/\${req.file.filename}\`;
  res.json({ url: resumeUrl, originalName: req.file.originalname });
});

module.exports = router;`,
    vulnerableLine: 9,
    options: [
      { text: "Double extension bypass and path traversal — original filename used in stored path", correct: true },
      { text: "MIME type not checked, only extension", correct: false },
      { text: "File size limit is too generous at 5MB", correct: false },
      { text: "No vulnerability — multer handles file uploads securely", correct: false }
    ],
    explanation: "The filename callback uses file.originalname directly, which is attacker-controlled. Two attack vectors: (1) Double extension: resume.pdf.php bypasses the extension check (extname returns .php — wait, actually extname returns .php so it would fail. But resume.php.pdf passes because extname returns .pdf). Actually, the real danger is (2) the originalname can contain path traversal: ../../../etc/cron.d/evil.pdf bypasses the .pdf extension check and writes outside the upload directory.",
    inputTrace: "file.originalname (e.g. '../../../tmp/evil.pdf') -> Date.now() + '-' + originalname -> diskStorage saves to traversed path",
    trap: "Multer with fileFilter and size limits looks like a secure setup. The extension check is correct for the allowed types. But multer.diskStorage passes through the original filename, and path.extname only looks at the last extension. The timestamp prefix seems to make the name unique and safe, but ../ before it still traverses.",
    fix: `const { v4: uuidv4 } = require('uuid');

const storage = multer.diskStorage({
  destination: '/var/www/uploads/resumes',
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    // Never use original filename — generate a safe unique name
    const uniqueName = uuidv4() + ext;
    cb(null, uniqueName);
  }
});`,
    filename: "resume_upload",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Easy — set the original filename in the multipart upload to include ../ sequences followed by a .pdf extension. <strong>Business impact:</strong> Arbitrary file write on the server. Overwrite application files, deploy backdoors, or modify configuration.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Upload a file with originalname set to ../../../tmp/test.pdf and verify no file appears at /tmp/test.pdf.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Never use original filenames in storage paths. Generate random names (UUID). Store original names in the database for display. Always use multer's built-in filename generation or a custom safe generator.</div>`,
  },

  {
    id: "d06_14",
    day: 6,
    order: 14,
    title: "Template File Loader",
    language: "python",
    difficulty: 2,
    category: "path-traversal",
    code: `from flask import Flask, request, jsonify, send_file
import os

app = Flask(__name__)
TEMPLATE_DIR = '/var/www/app/templates'

@app.route('/api/templates/<category>/<name>')
@login_required
def get_template(category, name):
    # Sanitize: remove any path separators from name
    safe_name = name.replace('/', '').replace('\\\\', '')

    template_path = os.path.join(TEMPLATE_DIR, category, safe_name)

    if not os.path.isfile(template_path):
        return jsonify({"error": "Template not found"}), 404

    return send_file(template_path)`,
    vulnerableLine: 14,
    options: [
      { text: "Path Traversal via unsanitized category parameter — only name is cleaned", correct: true },
      { text: "Bypass via URL-encoded path separators in name", correct: false },
      { text: "No vulnerability — path separators are stripped from the filename", correct: false },
      { text: "Information Disclosure via send_file MIME type detection", correct: false }
    ],
    explanation: "The developer sanitized the name parameter by removing path separators, but completely forgot to sanitize the category parameter. An attacker can use category=../../../../etc and name=passwd to read arbitrary files. The sanitization creates a false sense of security by protecting one input while leaving the other wide open.",
    inputTrace: "URL: /api/templates/../../../../etc/passwd -> category='../../../../etc', name='passwd' (clean, no slashes) -> os.path.join traverses via category",
    trap: "The sanitization of name shows the developer was thinking about path traversal. This makes the code look security-conscious. But the category parameter from the URL path is equally attacker-controlled and completely unsanitized. Partial sanitization is worse than none because it creates false confidence.",
    fix: `@app.route('/api/templates/<category>/<name>')
@login_required
def get_template(category, name):
    # Validate both parameters against allowlists
    if not category.isalnum() or not name.replace('-', '').replace('_', '').replace('.', '').isalnum():
        return jsonify({"error": "Invalid template path"}), 400

    template_path = os.path.join(TEMPLATE_DIR, category, name)
    real_path = os.path.realpath(template_path)

    # Verify resolved path is within the template directory
    if not real_path.startswith(os.path.realpath(TEMPLATE_DIR) + os.sep):
        return jsonify({"error": "Template not found"}), 404

    if not os.path.isfile(real_path):
        return jsonify({"error": "Template not found"}), 404

    return send_file(real_path)`,
    filename: "template_loader",
    impact: `<div class="impact-highlight"><strong>Exploitability:</strong> Trivial — the category is a URL path segment, easy to inject ../ sequences. <strong>Business impact:</strong> Read any file on the server: source code, credentials, private keys, database configuration.</div>`,
    prevention: `<div class="prevention-item"><strong>Test:</strong> Request /api/templates/../../../../etc/passwd and verify it returns 400, not the file. Test both category and name parameters independently.</div><div class="prevention-item"><strong>Prevention at scale:</strong> Sanitize ALL path components, not just some. Use os.path.realpath() and verify the resolved path is within the allowed directory. Better: use an allowlist of valid categories from a config file or database, not from the filesystem.</div>`,
  },
];
