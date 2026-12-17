import click


@click.command()
@click.option("--name", default="World", help="Name to greet.")
def greet(name):
    """Print a greeting for NAME."""
    click.echo(f"Hello, {name}!")


if __name__ == "__main__":
    greet()
