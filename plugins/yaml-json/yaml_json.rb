require "json"
require "date"
require "yaml"

values = JSON.parse($stdin.read)
data = values["data"].to_s
abort "Missing: YAML or JSON" if data.strip.empty?

begin
  if values["direction"] == "json to yaml"
    print JSON.parse(data).to_yaml
  else
    loader = Psych::ClassLoader::Restricted.new(%w[Date Time], [])
    reader = Psych::Visitors::ToRuby.new(Psych::ScalarScanner.new(loader), loader)
    docs = YAML.parse_stream(data).children.map { |d| reader.accept(d) }
    print JSON.pretty_generate(docs.length == 1 ? docs.first : docs)
  end
rescue JSON::ParserError, Psych::Exception => e
  abort "Not valid input: #{e.message.lines.first.strip}"
end
