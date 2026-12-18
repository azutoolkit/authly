require "file_utils"

# Type-checks the ```crystal blocks of the given Markdown files against this checkout, so the
# documentation cannot drift away from the API unnoticed.
#
#     crystal run scripts/check_docs.cr -- README.md docs/**/*.md
#
# A block is compiled with `--no-codegen` after `require "authly"` unless it requires the shard
# itself. A block that is only a fragment, or shows an API that no longer
# exists, opts out with `<!-- skip: reason -->` on the line before its fence.
module DocsCheck
  record Snippet, file : String, line : Int32, source : String

  FENCE_OPEN = /\A```crystal(\s.*)?\z/
  SKIP_MARK  = /\A<!-- skip(:.+)? -->\z/
  WORKERS    = 4

  def self.snippets(file : String) : Array(Snippet)
    found = [] of Snippet
    lines = File.read_lines(file)
    index = 0
    while index < lines.size
      if lines[index].matches?(FENCE_OPEN)
        skipped = index > 0 && SKIP_MARK.matches?(lines[index - 1].strip)
        start = index + 1
        index += 1
        body = [] of String
        while index < lines.size && lines[index].strip != "```"
          body << lines[index]
          index += 1
        end
        found << Snippet.new(file, start + 1, body.join('\n') + "\n") unless skipped
      end
      index += 1
    end
    found
  end

  # What a block may use without defining it, because an earlier block of its page (or the host
  # application) does: the definition is put before the block when it names one and assigns none.
  ASSUMED = {
    "config"         => %(config = Authly.config),
    "context"        => %(context = HTTP::Server::Context.new(HTTP::Request.new("GET", "/"), HTTP::Server::Response.new(IO::Memory.new))),
    "my_app_handler" => %(my_app_handler = HTTP::LogHandler.new),
    "code_verifier"  => %(code_verifier = Random::Secure.hex(32)),
    "code_challenge" => %(code_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
    "signing_key"    => %(signing_key = Ed25519::SigningKey.new),
    "challenge_data" => %(challenge_data = Authly::ChallengeResponse.create_challenge(client_id: "cli-client")),
    "MySession"      => <<-CR,
      module MySession
        def self.current_user_id(context : HTTP::Server::Context) : String?
          context.request.headers["X-User"]?
        end

        def self.user_id(context : HTTP::Server::Context) : String?
          context.request.headers["X-User"]?
        end
      end
      CR
    "UserRepo" => <<-CR,
      record User, id : String
      module UserRepo
        def self.find_by_social(provider : String, uid : String) : User?
        end

        def self.find_or_create_by_email(email : String, name : String?, avatar : String?) : User
          User.new("1")
        end

        def self.link_social(user_id : String, provider : String, uid : String) : Nil
        end

        def self.resolve_or_create_from_social(profile : Authly::SocialProfile) : String?
        end
      end
      CR
  }

  # Each block is compiled after `require "authly"` (unless it requires it itself) and the
  # `ASSUMED` definitions it needs.
  def self.prelude(snippet : Snippet) : String
    source = snippet.source
    head = source.includes?(%(require "authly")) ? "" : %(require "authly"\n)
    ASSUMED.each do |name, definition|
      next unless source.matches?(/(?<![\w.@:])#{name}\b/)
      next if source.matches?(/^\s*(#{name}\s*=[^=]|(class|module|struct|record)\s+#{name}\b)/m)
      head += definition + "\n"
    end
    head
  end

  def self.program(snippet : Snippet) : String
    prelude(snippet) + snippet.source
  end

  # Returns nil when the snippet compiles, otherwise the compiler's first error line.
  def self.failure(snippet : Snippet, dir : String, id : Int32) : String?
    path = File.join(dir, "snippet_#{id}.cr")
    File.write(path, program(snippet))
    error = IO::Memory.new
    status = Process.run("crystal", ["build", "--no-codegen", "--no-color", path], error: error, output: Process::Redirect::Close)
    return if status.success?
    error.to_s.lines.find(&.starts_with?("Error")) || error.to_s.lines.first? || "compile failed"
  end

  # `require "authly"` resolves like a shard in `lib/`: the temporary
  # directory holds an `authly` link to this checkout.
  def self.run(files : Array(String)) : Int32
    root = Dir.current
    dir = File.tempname("authly-docs-check")
    Dir.mkdir_p(dir)
    File.symlink(root, File.join(dir, "authly"))
    ENV["CRYSTAL_PATH"] = "#{dir}:#{File.join(root, "lib")}:#{`crystal env CRYSTAL_PATH`.strip}"
    all = files.flat_map { |file| snippets(file) }

    results = Channel({Snippet, String?}).new
    queue = Channel({Snippet, Int32}).new
    WORKERS.times do
      spawn do
        while job = queue.receive?
          snippet, id = job
          results.send({snippet, failure(snippet, dir, id)})
        end
      end
    end
    spawn do
      all.each_with_index { |snippet, id| queue.send({snippet, id}) }
      queue.close
    end

    failed = all.compact_map do
      snippet, error = results.receive
      next unless error
      puts "#{snippet.file}:#{snippet.line}: #{error}"
      snippet
    end
    puts "#{all.size} snippets checked, #{failed.size} failed"
    failed.empty? ? 0 : 1
  ensure
    FileUtils.rm_rf(dir) if dir
  end
end

exit DocsCheck.run(ARGV.to_a)
