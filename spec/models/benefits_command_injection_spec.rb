# frozen_string_literal: true
require "spec_helper"
require "tmpdir"

describe Benefits do
  describe ".make_backup" do
    it "does not execute shell commands embedded in the uploaded filename" do
      Dir.mktmpdir do |tmpdir|
        # Create a real source file so File.exist? returns true inside make_backup
        source_file = File.join(tmpdir, "real_upload.txt")
        File.write(source_file, "legitimate content")

        # Create a unique sentinel file path; the injection will try to create it
        sentinel_path = File.join(tmpdir, "cmd_injected_#{SecureRandom.hex(8)}")

        # Craft a malicious filename that embeds a shell command
        malicious_filename = "x; touch #{sentinel_path} ;"

        fake_file = double("uploaded_file")
        allow(fake_file).to receive(:original_filename).and_return(malicious_filename)

        # Call make_backup directly with the crafted filename
        Benefits.make_backup(fake_file, tmpdir, source_file)

        # Secure behavior: the injected command must NOT have been executed.
        # On vulnerable code the system() call runs `cp ... x; touch <sentinel> ;`
        # and the sentinel file is created — proving command injection occurred.
        expect(File.exist?(sentinel_path)).to be(false),
          "Command injection succeeded: the injected `touch` command was executed via Benefits.make_backup"
      end
    end
  end
end
