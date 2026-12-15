defmodule MyAppWeb.UserController do
  use MyAppWeb, :controller
  import Ecto.Query
  import SweetXml
  alias Ecto.Adapters.SQL
  alias MyApp.Repo

  @api_key System.get_env("STRIPE_API_KEY")
  @page_size 50

  def search(conn, %{"name" => name}) do
    {:ok, result} = SQL.query(Repo, "SELECT * FROM users WHERE name = $1", [name])
    rows = Repo.all(from o in "orders", where: o.customer == ^name, select: o.id)
    Ecto.Adapters.SQL.query!(Repo, "DELETE FROM sessions WHERE user = $1", [name])
    json(conn, %{result: result, rows: rows, key_set: @api_key != nil})
  end

  def archive(conn, params) do
    target = Path.basename(params["target"])
    System.cmd("tar", ["czf", "/tmp/archive.tgz", target])
    System.cmd("sh", ["-c", "sync && df -h"])
    :os.cmd(~c"uptime")
    System.shell("df -h")
    Port.open({:spawn_executable, "/usr/bin/lpr"}, [:binary, args: [target]])
    send_resp(conn, 204, "")
  end

  def login(conn, %{"user" => user, "password" => password}) do
    {:ok, handle} = :eldap.open([~c"ldap.example.com"])
    filter = :eldap.equalityMatch(~c"uid", String.to_charlist(user))
    {:ok, {:eldap_search_result, [entry | _], _}} =
      :eldap.search(handle, base: ~c"ou=people,dc=example,dc=com", filter: filter, attributes: [~c"uid"])
    {:eldap_entry, dn, _attrs} = entry
    :eldap.simple_bind(handle, dn, String.to_charlist(password))
    send_resp(conn, 200, "ok")
  end

  def email_for(doc, name) do
    doc
    |> xpath(~x"//user"l, name: ~x"./@name"s, email: ~x"./email/text()"s)
    |> Enum.find(fn user -> user.name == name end)
  end

  def hello(conn, %{"name" => name}) do
    render(conn, :hello, name: name)
  end

  def hello_plain(conn, _params) do
    html(conn, "<h1>Hello</h1>")
  end

  def bio_html(user) do
    Phoenix.HTML.raw(HtmlSanitizeEx.basic_html(user.bio))
  end

  def divider, do: raw("<hr class=\"divider\">")

  def download(conn, %{"file" => file}) do
    path = Path.join("/srv/files", Path.basename(file))
    send_file(conn, 200, path)
  end

  def show_file(conn, _params) do
    body = File.read!("/srv/files/terms.txt")
    text(conn, body)
  end

  def preview(conn, _params) do
    {:ok, resp} = HTTPoison.get("https://api.example.com/status")
    text(conn, resp.body)
  end

  def restore(conn, %{"state" => state}) do
    data = Plug.Crypto.non_executable_binary_to_term(Base.decode64!(state), [:safe])
    json(conn, data)
  end

  def restore_local(bin), do: :erlang.binary_to_term(bin, [:safe])

  def seal(key, iv, data) do
    :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, data, "", true)
  end

  def password_digest(password) do
    Argon2.hash_pwd_salt(password)
  end

  def etag(body) do
    :crypto.hash(:sha256, body) |> Base.encode16()
  end

  def new_session do
    session_token = :crypto.strong_rand_bytes(32) |> Base.url_encode64(padding: false)
    session_token
  end

  def jitter_ms do
    delay = :rand.uniform(500)
    delay
  end

  def after_login(conn, _params) do
    redirect(conn, to: ~p"/dashboard")
  end

  def docs(conn, _params) do
    redirect(conn, external: "https://docs.example.com")
  end

  def import_feed(xml) do
    {doc, _rest} = :xmerl_scan.string(String.to_charlist(xml), allow_entities: false)
    doc
  end

  def import_sweet(xml) do
    SweetXml.parse(xml, dtd: :none)
  end

  def calc(conn, %{"expr" => expr}) do
    {:ok, value} = Jason.decode(expr)
    json(conn, %{value: value})
  end

  def render_custom(assigns) do
    EEx.eval_string("Hello <%= @name %>", assigns: assigns)
  end

  def fetch_secure(url) do
    HTTPoison.get(url, [], ssl: [verify: :verify_peer, cacerts: :public_key.cacerts_get()])
  end

  def remember(conn, token) do
    put_resp_cookie(conn, "remember_me", token, http_only: true, secure: true, max_age: 2_592_000)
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
    user
    |> cast(attrs, [:email])
    |> validate_required([:email])
  end
end

config :my_app, MyApp.Repo, username: "app", password: System.fetch_env!("DB_PASSWORD"), hostname: "db.internal"
config :my_app, MyAppWeb.Endpoint, secret_key_base: System.fetch_env!("SECRET_KEY_BASE")
