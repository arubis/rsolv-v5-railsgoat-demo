# frozen_string_literal: true
require "spec_helper"
require "tmpdir"
require "base64"

# A named class that must be available on both sides of the Marshal round-trip.
# When Marshal.load deserializes an instance of this class it calls #marshal_load,
# which writes a sentinel file — proving that arbitrary attacker code ran inside
# the server process.
class MarshalRceProbe
  SENTINEL_FILE = File.join(Dir.tmpdir, "railsgoat_marshal_rce_proof.txt")

  def marshal_dump
    # Encode the payload: tell the deserialising side where to write the proof.
    [SENTINEL_FILE]
  end

  def marshal_load(arr)
    # This body executes inside the server process when Marshal.load is called
    # with an attacker-supplied payload.
    File.write(arr[0], "rce_executed_via_marshal_load")
  end
end

RSpec.describe PasswordResetsController, type: :controller do
  describe "POST #reset_password with a crafted Marshal payload" do
    before do
      # Remove any left-over sentinel file so the test is self-contained.
      File.delete(MarshalRceProbe::SENTINEL_FILE) if File.exist?(MarshalRceProbe::SENTINEL_FILE)
      skip unless verifying_fixed?
    end

    after do
      File.delete(MarshalRceProbe::SENTINEL_FILE) if File.exist?(MarshalRceProbe::SENTINEL_FILE)
    end

    it "does not execute attacker-controlled code embedded in the user parameter (prevents RCE via insecure deserialization)" do
      # Build a Marshal payload that runs code (writes the sentinel file) when
      # deserialized.  Encode it exactly as the controller expects: Base64.
      probe           = MarshalRceProbe.new
      malicious_param = Base64.strict_encode64(Marshal.dump(probe))

      # Submit the payload to the vulnerable action.
      post :reset_password, params: { user: malicious_param }

      # SECURE behaviour: the application must NOT call Marshal.load on
      # user-supplied data.  If the sentinel file exists, Marshal.load ran the
      # probe's code, proving remote code execution is possible.
      expect(File.exist?(MarshalRceProbe::SENTINEL_FILE)).to be(false),
        "INSECURE DESERIALIZATION (RCE): Marshal.load was called with attacker-" \
        "controlled input from params[:user].  The sentinel file was created, " \
        "proving arbitrary code execution inside the server process."
    end
  end
end
