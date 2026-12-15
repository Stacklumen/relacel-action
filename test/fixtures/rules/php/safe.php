<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Symfony\Component\Process\Process;

function find_user(mysqli $conn, PDO $pdo)
{
    $stmt = $conn->prepare("SELECT * FROM users WHERE id = ?");
    $stmt->bind_param("i", $_GET['id']);
    $stmt->execute();

    $rows = $pdo->prepare("SELECT * FROM orders WHERE status = :status");
    $rows->execute(['status' => $_POST['status']]);

    $id = (int) $_GET['id'];
    $one = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);
    $two = $pdo->query("SELECT * FROM users WHERE name = " . $pdo->quote($_REQUEST['name']));
    $limit = intval($_GET['limit']);
    $page = $pdo->query("SELECT * FROM users ORDER BY id LIMIT $limit");
    $ids = array_map('intval', (array) $_GET['ids']);
    $three = $pdo->query("SELECT * FROM users WHERE id IN (" . implode(',', $ids) . ")");
    return [$stmt, $rows, $one, $two, $three, $page, $pdo->query("SELECT COUNT(*) FROM users")];
}

function search_orders(Request $request)
{
    return DB::table('orders')->whereRaw('title LIKE ?', ['%' . $request->input('q') . '%'])->get();
}

function report($wpdb, $year)
{
    $sql = $wpdb->prepare("SELECT * FROM {$wpdb->prefix}reports WHERE year = %d", $_GET['year']);
    return $wpdb->get_results($sql);
}

function ping()
{
    $host = $_GET['host'];
    $out = shell_exec("ping -c 1 " . escapeshellarg($host));
    $quoted = escapeshellarg($_GET['dir']);
    exec("du -sh $quoted");
    $process = new Process(['ping', '-c', '1', $host]);
    $process->run();
    system("uptime");
    return $out;
}

function ldap_lookup($ds)
{
    $user = ldap_escape($_POST['username'], '', LDAP_ESCAPE_FILTER);
    return ldap_search($ds, "dc=example,dc=com", "(uid=" . $user . ")");
}

function xpath_lookup(DOMDocument $doc)
{
    $xp = new DOMXPath($doc);
    $id = (int) $_GET['id'];
    return [$xp->query("//user[@id=" . $id . "]"), $xp->query("//user[@active='true']")];
}

function greet()
{
    $name = $_GET['name'];
    echo "<h1>Hello " . htmlspecialchars($name, ENT_QUOTES, 'UTF-8') . "</h1>";
    print("<p>Results: " . count($_POST['items']) . "</p>");
    echo "<p>Welcome back</p>";
}

function download()
{
    $file = basename($_GET['file']);
    readfile("/var/www/uploads/" . $file);
    move_uploaded_file($_FILES['avatar']['tmp_name'], "/var/www/avatars/" . bin2hex(random_bytes(8)) . ".png");
    return file_get_contents("/var/www/templates/welcome.html");
}

function fetch_preview(Request $request)
{
    $ch = curl_init("https://api.example.com/v1/preview?url=" . urlencode($request->input('url')));
    curl_exec($ch);
    return Http::get('https://api.example.com/v1/status');
}

function load_cart()
{
    $cart = json_decode($_COOKIE['cart'], true);
    $legacy = unserialize($_COOKIE['legacy'], ['allowed_classes' => false]);
    return [$cart, $legacy];
}

function seal($data, $key, $iv, &$tag)
{
    return openssl_encrypt($data, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
}

function register($password, $body)
{
    $hash = password_hash($password, PASSWORD_DEFAULT);
    $etag = md5($body);
    $checksum = sha1_file('/var/www/release.tar.gz');
    return [$hash, $etag, $checksum];
}

define('DB_PASSWORD', getenv('DB_PASSWORD'));

class Mailer
{
    private $apiKey;
    private $password = "changeme";

    public function __construct()
    {
        $this->apiKey = getenv('MAIL_API_KEY');
    }

    public function connect()
    {
        return new PDO('mysql:host=db;dbname=app', 'app', getenv('DB_PASSWORD'));
    }
}

function reset_link($user)
{
    $resetToken = bin2hex(random_bytes(32));
    $otp = random_int(100000, 999999);
    $colour = mt_rand(0, 5);
    return [$resetToken, $otp, $colour];
}

function after_login(Request $request)
{
    header("Location: /dashboard");
    header("Location: /account?tab=" . urlencode($_GET['tab']));
    wp_safe_redirect($_GET['next']);
    return redirect('/home');
}

function parse_upload($xml)
{
    $doc = new DOMDocument();
    $doc->loadXML($xml, LIBXML_NONET);
    return simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NONET);
}

function calc($a, $b, $text, $vars)
{
    $sum = $a + $b;
    $out = preg_replace_callback('/\{(\w+)\}/', fn ($m) => $vars[$m[1]] ?? '', $text);
    $upper = preg_replace('/\s+/', ' ', $text);
    return [$sum, $out, $upper];
}

function page()
{
    $pages = ['home' => 'pages/home.php', 'about' => 'pages/about.php'];
    $page = $pages[$_GET['page']] ?? 'pages/home.php';
    require __DIR__ . '/config.php';
    include $pages['home'];
}

function dispatch()
{
    $actions = ['list' => 'list_items', 'show' => 'show_item'];
    $name = $actions[$_GET['action']] ?? 'list_items';
    return call_user_func('list_items', $_GET['arg']);
}

function preview($twig)
{
    return $twig->render('preview.html.twig', ['body' => $_POST['body']]);
}

function secure_client()
{
    $ch = curl_init('https://api.example.com/v1/status');
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
    $client = new GuzzleHttp\Client(['base_uri' => 'https://api.example.com', 'verify' => true]);
    return [$ch, $client];
}

function update_profile(Request $request, $user)
{
    $user->update($request->validated());
    $user->fill($request->only(['name', 'email']));
    return User::create(['name' => $_POST['name']]);
}

class Account extends Model
{
    protected $fillable = ['name', 'email'];
}

ini_set('display_errors', '0');
ini_set('log_errors', '1');
