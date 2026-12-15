defmodule MyAppWeb.UserController do
  use MyAppWeb, :controller
  import SweetXml
  alias Ecto.Adapters.SQL
  alias MyApp.Repo

  # ruleid: relacel.elixir.hardcoded-credentials.literal-secret
  @api_key "zx_fake_51HbQe2KxYz9"

  def search(conn, %{"name" => name}) do
    # ruleid: relacel.elixir.sql-injection.interpolated-query
    {:ok, result} = SQL.query(Repo, "SELECT * FROM users WHERE name = '#{name}'", [])
    # ruleid: relacel.elixir.sql-injection.interpolated-query
    rows = Repo.query!("SELECT * FROM orders WHERE customer = " <> name)
    # ruleid: relacel.elixir.sql-injection.interpolated-query
    Ecto.Adapters.SQL.query!(Repo, "DELETE FROM sessions WHERE user = '#{name}'")
    json(conn, %{result: result, rows: rows})
  end

  def archive(conn, params) do
    target = params["target"]
    # ruleid: relacel.elixir.command-injection.shell-c
    System.cmd("sh", ["-c", "tar czf /tmp/archive.tgz " <> target])
    # ruleid: relacel.elixir.command-injection.os-shell
    :os.cmd(String.to_charlist("ping -c 1 " <> target))
    # ruleid: relacel.elixir.command-injection.os-shell
    System.shell("convert #{target} /tmp/out.png")
    # ruleid: relacel.elixir.command-injection.os-shell
    Port.open({:spawn, "lpr #{target}"}, [:binary])
    send_resp(conn, 204, "")
  end

  def login(conn, %{"user" => user, "password" => password}) do
    {:ok, handle} = :eldap.open([~c"ldap.example.com"])
    # ruleid: relacel.elixir.ldap-injection.interpolated-dn
    :eldap.simple_bind(handle, ~c"uid=#{user},ou=people,dc=example,dc=com", String.to_charlist(password))
    # ruleid: relacel.elixir.ldap-injection.interpolated-dn
    :eldap.simple_bind(handle, String.to_charlist("uid=#{user},ou=people,dc=example,dc=com"), password)
    send_resp(conn, 200, "ok")
  end

  def email_for(doc, name) do
    # ruleid: relacel.elixir.xpath-injection.interpolated-xpath
    doc |> xpath(~x"//user[@name='#{name}']/email/text()"s)
  end

  def node_for(doc, name) do
    # ruleid: relacel.elixir.xpath-injection.interpolated-xpath
    :xmerl_xpath.string(String.to_charlist("//user[@name='#{name}']"), doc)
  end

  def hello(conn, %{"name" => name}) do
    # ruleid: relacel.elixir.xss.html-response
    html(conn, "<h1>Hello #{name}</h1>")
  end

  def hello_plain(conn, params) do
    # ruleid: relacel.elixir.xss.html-response
    conn |> put_resp_content_type("text/html") |> send_resp(200, "<p>#{params["msg"]}</p>")
  end

  def bio_html(user) do
    # ruleid: relacel.elixir.xss.raw-html
    Phoenix.HTML.raw(user.bio)
  end

  def download(conn, %{"file" => file}) do
    path = Path.join("/srv/files", file)
    # ruleid: relacel.elixir.path-traversal.request-path
    send_file(conn, 200, path)
  end

  def show_file(conn, params) do
    # ruleid: relacel.elixir.path-traversal.request-path
    body = File.read!(Path.join("/srv/files", params["name"]))
    text(conn, body)
  end

  def preview(conn, %{"url" => url}) do
    # ruleid: relacel.elixir.ssrf.request-url
    {:ok, resp} = HTTPoison.get(url)
    text(conn, resp.body)
  end

  def preview_req(conn, params) do
    # ruleid: relacel.elixir.ssrf.request-url
    resp = Req.get!(params["url"])
    text(conn, resp.body)
  end

  def restore(conn, %{"state" => state}) do
    # ruleid: relacel.elixir.deserialization.binary-to-term
    data = :erlang.binary_to_term(Base.decode64!(state))
    json(conn, data)
  end

  def seal(key, iv, data) do
    # ruleid: relacel.elixir.weak-crypto.broken-cipher
    :crypto.crypto_one_time(:des_ede3_cbc, key, iv, data, true)
  end

  def seal_ecb(key, data) do
    # ruleid: relacel.elixir.weak-crypto.broken-cipher
    :crypto.crypto_one_time(:aes_256_ecb, key, data, true)
  end

  def password_digest(password) do
    # ruleid: relacel.elixir.weak-hash.md5-sha1
    :crypto.hash(:md5, password) |> Base.encode16()
  end

  def legacy_digest(password) do
    # ruleid: relacel.elixir.weak-hash.md5-sha1
    :crypto.hash(:sha, password)
  end

  def new_session do
    # ruleid: relacel.elixir.insecure-randomness.rand-for-secret
    session_token = :rand.uniform(1_000_000_000) |> Integer.to_string()
    session_token
  end

  defp generate_reset_token(length) do
    # ruleid: relacel.elixir.insecure-randomness.rand-for-secret
    for _ <- 1..length, into: "", do: <<Enum.random(?a..?z)>>
  end

  def after_login(conn, %{"next" => next}) do
    # ruleid: relacel.elixir.open-redirect.external-redirect
    redirect(conn, external: next)
  end

  def back(conn, params) do
    # ruleid: relacel.elixir.open-redirect.external-redirect
    conn |> put_resp_header("location", params["return_to"]) |> send_resp(302, "")
  end

  def import_feed(xml) do
    # ruleid: relacel.elixir.xxe.xmerl-entities
    {doc, _rest} = :xmerl_scan.string(String.to_charlist(xml))
    doc
  end

  def import_sweet(xml) do
    # ruleid: relacel.elixir.xxe.sweetxml-dtd
    SweetXml.parse(xml)
  end

  def calc(conn, %{"expr" => expr}) do
    # ruleid: relacel.elixir.code-injection.eval-string
    {value, _binding} = Code.eval_string(expr)
    json(conn, %{value: value})
  end

  def render_custom(template, assigns) do
    # ruleid: relacel.elixir.code-injection.eval-string
    EEx.eval_string(template, assigns: assigns)
  end

  def fetch_insecure(url) do
    # ruleid: relacel.elixir.tls-verification-disabled.verify-none
    HTTPoison.get(url, [], ssl: [verify: :verify_none])
  end

  def remember(conn, token) do
    # ruleid: relacel.elixir.insecure-cookie.flags-off
    put_resp_cookie(conn, "remember_me", token, http_only: false, max_age: 2_592_000)
  end
end

defmodule MyApp.Accounts.User do
  use Ecto.Schema
  import Ecto.Changeset

  schema "users" do
    field :email, :string
    field :role, :string
  end

  def changeset(user, attrs) do
    # ruleid: relacel.elixir.mass-assignment.cast-all-fields
    changeset = user |> cast(attrs, __MODULE__.__schema__(:fields))
    validate_required(changeset, [:email])
  end
end

# ruleid: relacel.elixir.hardcoded-credentials.literal-secret
config :my_app, MyApp.Repo, username: "app", password: "Sup3rS3cret-Prod!", hostname: "db.internal"
