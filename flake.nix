{
  description = "ageauth: ingest central CLI auth into age-encrypted NixOS/Colmena secrets";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = {nixpkgs, ...}: let
    system = "x86_64-linux";
    pkgs = nixpkgs.legacyPackages.${system};
    ageauth = pkgs.python312Packages.buildPythonApplication {
      pname = "ageauth";
      version = "0.1.0";
      pyproject = true;
      src = ./.;

      build-system = with pkgs.python312Packages; [
        hatchling
      ];

      dependencies = with pkgs.python312Packages; [
        pydantic
        pyyaml
        rich
        typer
      ];

      propagatedBuildInputs = with pkgs; [
        age
        ssh-to-age
        rsync
      ];

      nativeCheckInputs = with pkgs.python312Packages; [
        pytest
      ];

      checkPhase = ''
        runHook preCheck
        pytest -q
        runHook postCheck
      '';

      meta = {
        description = "Ingest local CLI auth into age-encrypted NixOS and Colmena secrets";
        homepage = "https://github.com/carrion256/ageauth";
        license = pkgs.lib.licenses.gpl3Plus;
        mainProgram = "ageauth";
        platforms = pkgs.lib.platforms.linux;
      };
    };
  in {
    packages.${system} = {
      default = ageauth;
      ageauth = ageauth;
    };

    apps.${system}.default = {
      type = "app";
      program = "${ageauth}/bin/ageauth";
      meta = ageauth.meta;
    };

    devShells.${system}.default = pkgs.mkShell {
      packages = with pkgs; [
        age
        rage
        ssh-to-age
        uv
        python312
        ruff
      ];

      shellHook = ''
        export UV_PROJECT_ENVIRONMENT="''${UV_PROJECT_ENVIRONMENT:-.venv}"
        echo "ageauth dev shell: age/rage/ssh-to-age/uv available"
      '';
    };

    formatter.${system} = pkgs.alejandra;
  };
}
