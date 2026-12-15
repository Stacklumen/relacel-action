<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Symfony\Component\HttpFoundation\RedirectResponse;

function find_user(mysqli $conn, PDO $pdo)
{
    $id = $_GET['id'];
    $sql = "SELECT * FROM users WHERE id = " . $id;
    // ruleid: relacel.php.sql-injection.request-data-in-query
    $result = mysqli_query($conn, $sql);

    // ruleid: relacel.php.sql-injection.concatenated-query
    $rows = $pdo->query("SELECT * FROM orders WHERE status = '" . $_POST['status'] . "'");

    $name = $_REQUEST['name'];
    // ruleid: relacel.php.sql-injection.concatenated-query
    $stmt = $pdo->prepare("SELECT * FROM users WHERE name = '$name'");
    return [$result, $rows, $stmt];
}

function search_orders(Request $request)
{
    $term = $request->input('q');
    $where = "title LIKE '%{$term}%'";
    // ruleid: relacel.php.sql-injection.request-data-in-query
    return DB::table('orders')->whereRaw($where)->get();
}

function report($db, $table, $year)
{
    // ruleid: relacel.php.sql-injection.concatenated-query
    return $db->get_results(sprintf("SELECT * FROM %s WHERE year = %s", $table, $year));
}

function ping()
{
    $host = $_GET['host'];
    $cmd = "ping -c 1 " . $host;
    // ruleid: relacel.php.command-injection.request-data-in-command
    return shell_exec($cmd);
}

function archive($dir)
{
    // ruleid: relacel.php.command-injection.concatenated-command
    system("tar czf /tmp/backup.tgz " . $dir);
    // ruleid: relacel.php.command-injection.concatenated-command
    $out = `du -sh $dir`;
    // ruleid: relacel.php.command-injection.concatenated-command
    exec("convert {$_FILES['img']['name']} out.png");
    return $out;
}

function ldap_lookup($ds)
{
    $user = $_POST['username'];
    // ruleid: relacel.php.ldap-injection.request-data-in-filter
    return ldap_search($ds, "dc=example,dc=com", "(uid=" . $user . ")");
}

function xpath_lookup(DOMDocument $doc)
{
    $xp = new DOMXPath($doc);
    $name = $_GET['name'];
    // ruleid: relacel.php.xpath-injection.request-data-in-xpath
    return $xp->query("//user[@name='" . $name . "']");
}

function xpath_simple(SimpleXMLElement $xml)
{
    // ruleid: relacel.php.xpath-injection.request-data-in-xpath
    return $xml->xpath("//item[@id='{$_GET['id']}']");
}

function greet()
{
    $name = $_GET['name'];
    // ruleid: relacel.php.xss.request-data-echoed
    echo "<h1>Hello " . $name . "</h1>";
    // ruleid: relacel.php.xss.request-data-echoed
    print("<p>Search: " . $_POST['q'] . "</p>");
}

function download()
{
    $file = $_GET['file'];
    // ruleid: relacel.php.path-traversal.request-data-in-file-path
    readfile("/var/www/uploads/" . $file);
    // ruleid: relacel.php.path-traversal.request-data-in-file-path
    $body = file_get_contents($_GET['doc']);
    // ruleid: relacel.php.path-traversal.request-data-in-file-path
    move_uploaded_file($_FILES['avatar']['tmp_name'], "/var/www/avatars/" . $_FILES['avatar']['name']);
    return $body;
}

function fetch_preview(Request $request)
{
    $url = $request->input('url');
    // ruleid: relacel.php.ssrf.request-data-in-url
    $ch = curl_init($url);
    curl_exec($ch);
    // ruleid: relacel.php.ssrf.request-data-in-url
    return Http::get($request->query('callback'));
}

function load_cart()
{
    // ruleid: relacel.php.deserialization.unserialize
    return unserialize($_COOKIE['cart']);
}

function seal($data, $key, $iv)
{
    // ruleid: relacel.php.weak-crypto.broken-cipher
    $a = openssl_encrypt($data, 'des-ede3-cbc', $key, 0, $iv);
    // ruleid: relacel.php.weak-crypto.broken-cipher
    $b = openssl_encrypt($data, 'aes-256-ecb', $key);
    // ruleid: relacel.php.weak-crypto.broken-cipher
    $c = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $data, MCRYPT_MODE_CBC, $iv);
    return [$a, $b, $c];
}

function register($password, $salt)
{
    // ruleid: relacel.php.weak-hash.fast-password-hash
    $hash = md5($password);
    // ruleid: relacel.php.weak-hash.fast-password-hash
    $other = hash('sha256', $salt . $password);
    return [$hash, $other];
}

// ruleid: relacel.php.hardcoded-credentials.assigned-secret
define('DB_PASSWORD', 'Tr0ub4dor&3-prod');

class Mailer
{
    // ruleid: relacel.php.hardcoded-credentials.assigned-secret
    private $apiKey = "zx_fake_51HxQe2kTn8aZ";

    public function connect()
    {
        // ruleid: relacel.php.hardcoded-credentials.assigned-secret
        return new PDO('mysql:host=db;dbname=app', 'app', 'hunter2-production');
    }
}

function reset_link($user)
{
    // ruleid: relacel.php.insecure-randomness.weak-random-for-secret
    $resetToken = md5(uniqid((string) mt_rand(), true));
    // ruleid: relacel.php.insecure-randomness.weak-random-for-secret
    $otp = rand(100000, 999999);
    return [$resetToken, $otp];
}

function after_login(Request $request)
{
    $next = $_GET['next'];
    // ruleid: relacel.php.open-redirect.request-data-in-redirect
    header("Location: " . $next);
    // ruleid: relacel.php.open-redirect.request-data-in-redirect
    return redirect()->away($request->input('return_to'));
}

function symfony_back()
{
    // ruleid: relacel.php.open-redirect.request-data-in-redirect
    return new RedirectResponse($_POST['back']);
}

function parse_upload($xml)
{
    $doc = new DOMDocument();
    // ruleid: relacel.php.xxe.entity-loading-enabled
    $doc->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD);
    // ruleid: relacel.php.xxe.entity-loading-enabled
    libxml_disable_entity_loader(false);
    // ruleid: relacel.php.xxe.entity-loading-enabled
    return simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT);
}

function calc($expr, $text)
{
    // ruleid: relacel.php.code-injection.eval-dynamic-code
    $value = eval('return ' . $expr . ';');
    // ruleid: relacel.php.code-injection.eval-dynamic-code
    $out = preg_replace('/\{(\w+)\}/e', '$vars["\\1"]', $text);
    // ruleid: relacel.php.code-injection.eval-dynamic-code
    $fn = create_function('$a', 'return $a * 2;');
    return [$value, $out, $fn];
}

function page()
{
    $page = $_GET['page'];
    // ruleid: relacel.php.code-injection.request-data-in-include
    include "pages/" . $page . ".php";
}

function dispatch()
{
    $action = $_GET['action'];
    // ruleid: relacel.php.code-injection.request-data-as-callable
    call_user_func($action, $_GET['arg']);
    $handler = $_POST['handler'];
    // ruleid: relacel.php.code-injection.request-data-as-callable
    return $handler();
}

function preview($twig)
{
    // ruleid: relacel.php.template-injection.request-data-as-template
    $tpl = $twig->createTemplate($_POST['body']);
    return $tpl->render([]);
}

function insecure_client($url)
{
    $ch = curl_init('https://api.example.com/v1/status');
    // ruleid: relacel.php.tls-verification-disabled.peer-verification-off
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
    // ruleid: relacel.php.tls-verification-disabled.peer-verification-off
    $client = new GuzzleHttp\Client(['base_uri' => 'https://api.example.com', 'verify' => false]);
    return [$ch, $client];
}

function update_profile(Request $request, $user)
{
    // ruleid: relacel.php.mass-assignment.request-data-to-model
    $user->update($request->all());
    // ruleid: relacel.php.mass-assignment.request-data-to-model
    return User::create($_POST);
}

// ruleid: relacel.php.mass-assignment.request-data-to-model
class Account extends Model
{
    protected $guarded = [];
}

// ruleid: relacel.php.debug-enabled.display-errors-on
ini_set('display_errors', '1');

if (isset($_GET['debug'])) {
    // ruleid: relacel.php.debug-enabled.phpinfo
    phpinfo();
}
